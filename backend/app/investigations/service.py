"""Investigation case management and chronological incident timeline builder."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.detection import DetectionAlert
from app.models.investigation import (
    CaseNote,
    CorrelationIncident,
    InvestigationCase,
    TimelineEntry,
)
from app.models.telemetry import NormalizedEvent
from app.schemas.investigation import CaseCreateRequest, CaseUpdateRequest, TimelineEntryCreate


def create_investigation_case(db: Session, req: CaseCreateRequest) -> InvestigationCase:
    """Create a case and auto-populate its chronological timeline from linked alerts or correlation."""
    alert_uids = list(req.alert_uids)
    corr_incident: CorrelationIncident | None = None

    if req.correlation_uid:
        corr_incident = db.scalar(
            select(CorrelationIncident).where(
                CorrelationIncident.correlation_uid == req.correlation_uid
            )
        )
        if corr_incident:
            for auid in corr_incident.alert_uids:
                if auid not in alert_uids:
                    alert_uids.append(auid)

    alerts: list[DetectionAlert] = []
    if alert_uids:
        alerts = list(
            db.scalars(
                select(DetectionAlert).where(DetectionAlert.alert_uid.in_(alert_uids))
            ).all()
        )

    risk_score = 0.0
    hostname = None
    username = None
    techniques: set[str] = set()

    if corr_incident:
        risk_score = corr_incident.risk_score
        hostname = corr_incident.hostname
        username = corr_incident.username
        techniques.update(corr_incident.mitre_techniques or [])
    if alerts:
        risk_score = max(risk_score, max(a.risk_score for a in alerts))
        hostname = hostname or alerts[0].hostname
        username = username or next((a.username for a in alerts if a.username), None)
        for a in alerts:
            techniques.update(a.mitre_techniques or [])

    case_uid = f"CASE-{datetime.now(UTC).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    case = InvestigationCase(
        case_uid=case_uid,
        title=req.title,
        description=req.description,
        severity=req.severity,
        status="open",
        assignee=req.assignee,
        hostname=hostname,
        username=username,
        risk_score=risk_score,
        mitre_techniques=sorted(techniques),
        recommendations=[
            "Validate user/host authorization for the observed actions.",
            "Preserve raw event logs and collect volatile artifacts if unauthorized.",
            "Update detection tuning rules if confirmed benign administrative activity.",
        ],
    )
    db.add(case)
    db.flush()

    seen_event_uids: set[str] = set()
    for alert in sorted(alerts, key=lambda a: a.event_timestamp):
        alert.case_id = case.id
        if alert.status == "open":
            alert.status = "investigating"

        db.add(
            TimelineEntry(
                case_id=case.id,
                event_time=alert.event_timestamp,
                entry_type="alert",
                title=f"Alert: {alert.rule_title}",
                details=f"{alert.summary} (Risk Score: {alert.risk_score})",
                event_uid=alert.event_uid,
                alert_uid=alert.alert_uid,
                mitre_technique=(alert.mitre_techniques[0] if alert.mitre_techniques else None),
                data_origin=alert.data_origin,
            )
        )

        # Attach underlying normalized events into chronological timeline
        rel_uids = alert.related_event_uids or [alert.event_uid]
        events = list(
            db.scalars(
                select(NormalizedEvent)
                .where(NormalizedEvent.event_uid.in_(rel_uids))
                .order_by(NormalizedEvent.timestamp.asc())
            ).all()
        )
        for evt in events:
            if evt.event_uid in seen_event_uids:
                continue
            seen_event_uids.add(evt.event_uid)
            cmd_preview = (evt.command_line or evt.dns_query or evt.registry_path or evt.file_path or "")[:180]
            db.add(
                TimelineEntry(
                    case_id=case.id,
                    event_time=evt.timestamp,
                    entry_type="event",
                    title=f"{evt.source} Event ID {evt.event_id} ({evt.process_name or evt.username or evt.hostname})",
                    details=cmd_preview or f"Host={evt.hostname}, Channel={evt.channel}",
                    event_uid=evt.event_uid,
                    alert_uid=alert.alert_uid,
                    mitre_technique=(evt.mitre_techniques[0] if evt.mitre_techniques else None),
                    data_origin=evt.data_origin,
                )
            )

    if corr_incident:
        db.add(
            TimelineEntry(
                case_id=case.id,
                event_time=corr_incident.last_seen,
                entry_type="correlation",
                title=f"Correlation Triggered: {corr_incident.rule_name}",
                details=corr_incident.description,
                mitre_technique=(
                    corr_incident.mitre_techniques[0] if corr_incident.mitre_techniques else None
                ),
                data_origin=corr_incident.data_origin,
            )
        )

    db.commit()
    return get_case_by_id(db, case.id)  # type: ignore[return-value]


def get_case_by_id(db: Session, case_id: int) -> InvestigationCase | None:
    stmt = (
        select(InvestigationCase)
        .options(
            selectinload(InvestigationCase.notes),
            selectinload(InvestigationCase.timeline_entries),
        )
        .where(InvestigationCase.id == case_id)
    )
    case = db.scalar(stmt)
    if case:
        case.timeline_entries.sort(key=lambda t: t.event_time)
    return case


def update_case(db: Session, case: InvestigationCase, req: CaseUpdateRequest) -> InvestigationCase:
    if req.status is not None:
        case.status = req.status
    if req.severity is not None:
        case.severity = req.severity
    if req.assignee is not None:
        case.assignee = req.assignee
    if req.conclusion is not None:
        case.conclusion = req.conclusion
    if req.recommendations is not None:
        case.recommendations = req.recommendations
    db.commit()
    return get_case_by_id(db, case.id)  # type: ignore[return-value]


def add_case_note(db: Session, case: InvestigationCase, *, author: str, content: str) -> CaseNote:
    note = CaseNote(case_id=case.id, author=author, content=content)
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


def add_timeline_entry(db: Session, case: InvestigationCase, req: TimelineEntryCreate) -> TimelineEntry:
    entry = TimelineEntry(
        case_id=case.id,
        event_time=req.event_time,
        entry_type=req.entry_type,
        title=req.title,
        details=req.details,
        mitre_technique=req.mitre_technique,
        data_origin="analyst",
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
