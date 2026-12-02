"""Investigation report generation and download endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.settings import get_settings
from app.database import get_db
from app.investigations import get_case_by_id
from app.models.investigation import ReportRecord
from app.reporting import generate_investigation_report
from app.schemas.investigation import ReportGenerateRequest, ReportRecordOut

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("", response_model=list[ReportRecordOut])
def list_reports(db: Session = Depends(get_db)) -> list[ReportRecord]:
    return list(
        db.scalars(select(ReportRecord).order_by(ReportRecord.generated_at.desc())).all()
    )


@router.post("/generate", response_model=ReportRecordOut)
def generate_report(
    req: ReportGenerateRequest, db: Session = Depends(get_db)
) -> ReportRecord:
    case = get_case_by_id(db, req.case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    reports_dir = get_settings().resolved_reports_dir
    return generate_investigation_report(
        db, case=case, reports_dir=reports_dir, report_format=req.report_format
    )


@router.get("/{report_uid}/download")
def download_report(report_uid: str, db: Session = Depends(get_db)) -> FileResponse:
    rec = db.scalar(select(ReportRecord).where(ReportRecord.report_uid == report_uid))
    if not rec:
        raise HTTPException(status_code=404, detail="Report not found")
    path = Path(rec.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing from disk")
    media_type = {
        "markdown": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
        "json": "application/json",
    }.get(rec.report_format, "application/octet-stream")
    return FileResponse(path=path, media_type=media_type, filename=path.name)
