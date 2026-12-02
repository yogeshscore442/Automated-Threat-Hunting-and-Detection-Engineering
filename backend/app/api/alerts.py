"""Alert triage and correlation incident endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.detection import DetectionAlert
from app.models.investigation import CorrelationIncident
from app.schemas.detection import AlertOut, AlertUpdateRequest
from app.schemas.investigation import CorrelationIncidentOut

router = APIRouter(prefix="/api", tags=["alerts-correlations"])


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    data_origin: str | None = None,
    hostname: str | None = None,
    rule_id: str | None = None,
    suppressed: bool | None = None,
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[DetectionAlert]:
    stmt = select(DetectionAlert)
    if status:
        stmt = stmt.where(DetectionAlert.status == status)
    if severity:
        stmt = stmt.where(DetectionAlert.severity == severity)
    if data_origin:
        stmt = stmt.where(DetectionAlert.data_origin == data_origin)
    if hostname:
        stmt = stmt.where(DetectionAlert.hostname.ilike(f"%{hostname}%"))
    if rule_id:
        stmt = stmt.where(DetectionAlert.rule_id == rule_id)
    if suppressed is not None:
        stmt = stmt.where(DetectionAlert.suppressed.is_(suppressed))

    return list(
        db.scalars(
            stmt.order_by(DetectionAlert.risk_score.desc(), DetectionAlert.event_timestamp.desc()).limit(limit)
        ).all()
    )


@router.patch("/alerts/{alert_uid}", response_model=AlertOut)
def update_alert(
    alert_uid: str,
    req: AlertUpdateRequest,
    db: Session = Depends(get_db),
) -> DetectionAlert:
    alert = db.scalar(select(DetectionAlert).where(DetectionAlert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if req.status is not None:
        alert.status = req.status
    if req.analyst_notes is not None:
        alert.analyst_notes = req.analyst_notes
    if req.case_id is not None:
        alert.case_id = req.case_id
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/correlations", response_model=list[CorrelationIncidentOut])
def list_correlations(
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
) -> list[CorrelationIncident]:
    return list(
        db.scalars(
            select(CorrelationIncident)
            .order_by(CorrelationIncident.risk_score.desc(), CorrelationIncident.last_seen.desc())
            .limit(limit)
        ).all()
    )
