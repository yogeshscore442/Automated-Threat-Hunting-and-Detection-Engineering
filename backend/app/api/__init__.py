"""API routers package."""

from .alerts import router as alerts_router
from .cases import router as cases_router
from .dashboard import router as dashboard_router
from .events import router as events_router
from .health import router as health_router
from .hunting import router as hunting_router
from .ingestion import router as ingestion_router
from .mitre import router as mitre_router
from .reports import router as reports_router
from .rules import router as rules_router

ALL_ROUTERS = [
    health_router,
    ingestion_router,
    events_router,
    rules_router,
    alerts_router,
    hunting_router,
    cases_router,
    reports_router,
    mitre_router,
    dashboard_router,
]

__all__ = ["ALL_ROUTERS"]
