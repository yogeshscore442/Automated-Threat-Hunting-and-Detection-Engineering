"""Investigation case management and timeline endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.investigations import (
    add_case_note,
    add_timeline_entry,
    create_investigation_case,
    get_case_by_id,
    update_case,
)
from app.models.investigation import InvestigationCase
from app.schemas.investigation import (
    CaseCreateRequest,
    CaseNoteCreate,
    CaseNoteOut,
    CaseOut,
    CaseUpdateRequest,
    TimelineEntryCreate,
    TimelineEntryOut,
)

router = APIRouter(prefix="/api/cases", tags=["cases"])


@router.get("", response_model=list[CaseOut])
def list_cases(db: Session = Depends(get_db)) -> list[InvestigationCase]:
    stmt = (
        select(InvestigationCase)
        .options(
            selectinload(InvestigationCase.notes),
            selectinload(InvestigationCase.timeline_entries),
        )
        .order_by(InvestigationCase.created_at.desc())
    )
    cases = list(db.scalars(stmt).all())
    for c in cases:
        c.timeline_entries.sort(key=lambda t: t.event_time)
    return cases


@router.post("", response_model=CaseOut)
def create_case(req: CaseCreateRequest, db: Session = Depends(get_db)) -> InvestigationCase:
    return create_investigation_case(db, req)


@router.get("/{case_id}", response_model=CaseOut)
def get_case(case_id: int, db: Session = Depends(get_db)) -> InvestigationCase:
    case = get_case_by_id(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.patch("/{case_id}", response_model=CaseOut)
def patch_case(
    case_id: int, req: CaseUpdateRequest, db: Session = Depends(get_db)
) -> InvestigationCase:
    case = get_case_by_id(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return update_case(db, case, req)


@router.post("/{case_id}/notes", response_model=CaseNoteOut)
def post_case_note(
    case_id: int, req: CaseNoteCreate, db: Session = Depends(get_db)
) -> object:
    case = get_case_by_id(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return add_case_note(db, case, author=req.author, content=req.content)


@router.post("/{case_id}/timeline", response_model=TimelineEntryOut)
def post_timeline_entry(
    case_id: int, req: TimelineEntryCreate, db: Session = Depends(get_db)
) -> object:
    case = get_case_by_id(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return add_timeline_entry(db, case, req)
