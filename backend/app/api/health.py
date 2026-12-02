"""Health and system status endpoints."""

from __future__ import annotations

import platform
import sys

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import __version__
from app.api.deps import get_collector_manager
from app.collectors import CollectorManager, is_windows_admin
from app.config.settings import get_settings
from app.database import get_db
from app.models.detection import DetectionAlert, DetectionRuleRecord
from app.models.telemetry import NormalizedEvent

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def health_check(
    db: Session = Depends(get_db),
    collector_mgr: CollectorManager = Depends(get_collector_manager),
) -> dict[str, object]:
    settings = get_settings()
    db.execute(text("SELECT 1"))
    total_events = db.scalar(select(func.count(NormalizedEvent.id))) or 0
    total_alerts = db.scalar(select(func.count(DetectionAlert.id))) or 0
    total_rules = db.scalar(select(func.count(DetectionRuleRecord.id))) or 0

    return {
        "status": "ok",
        "app_name": settings.app_name,
        "version": __version__,
        "environment": settings.env,
        "host": settings.host,
        "port": settings.port,
        "platform": platform.platform(),
        "python_version": sys.version.split()[0],
        "is_admin": is_windows_admin(),
        "collector_running": collector_mgr.is_running,
        "counts": {
            "events": total_events,
            "alerts": total_alerts,
            "rules": total_rules,
        },
    }
