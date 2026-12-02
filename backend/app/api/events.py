"""Normalized telemetry event exploration endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.telemetry import NormalizedEvent
from app.schemas.telemetry import CanonicalEventSchema, EventListResponse

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("", response_model=EventListResponse)
def list_events(
    source: str | None = None,
    event_id: int | None = None,
    hostname: str | None = None,
    username: str | None = None,
    data_origin: str | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    stmt = select(NormalizedEvent)
    count_stmt = select(func.count(NormalizedEvent.id))

    filters = []
    if source:
        filters.append(NormalizedEvent.source == source)
    if event_id is not None:
        filters.append(NormalizedEvent.event_id == event_id)
    if hostname:
        filters.append(NormalizedEvent.hostname.ilike(f"%{hostname}%"))
    if username:
        filters.append(NormalizedEvent.username.ilike(f"%{username}%"))
    if data_origin:
        filters.append(NormalizedEvent.data_origin == data_origin)
    if search:
        pat = f"%{search}%"
        filters.append(
            or_(
                NormalizedEvent.command_line.ilike(pat),
                NormalizedEvent.process_name.ilike(pat),
                NormalizedEvent.dns_query.ilike(pat),
                NormalizedEvent.file_path.ilike(pat),
                NormalizedEvent.registry_path.ilike(pat),
            )
        )

    for f in filters:
        stmt = stmt.where(f)
        count_stmt = count_stmt.where(f)

    total = db.scalar(count_stmt) or 0
    items = list(
        db.scalars(
            stmt.order_by(NormalizedEvent.timestamp.desc()).offset(offset).limit(limit)
        ).all()
    )
    return {"total": total, "items": items}


@router.get("/{event_uid}", response_model=CanonicalEventSchema)
def get_event_detail(event_uid: str, db: Session = Depends(get_db)) -> NormalizedEvent:
    evt = db.scalar(select(NormalizedEvent).where(NormalizedEvent.event_uid == event_uid))
    if not evt:
        raise HTTPException(status_code=404, detail="Event not found")
    return evt
