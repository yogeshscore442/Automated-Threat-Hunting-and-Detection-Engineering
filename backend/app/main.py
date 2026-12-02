"""ThreatHunt-X FastAPI application entrypoint with lifespan lifecycle management."""

from __future__ import annotations

from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import sessionmaker

from app import __version__
from app.api import ALL_ROUTERS
from app.collectors import CollectorManager
from app.config import configure_logging, get_logger, get_settings
from app.database import create_app_engine, get_db, init_db
from app.services import PlatformServices

logger = get_logger(__name__)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()

    app_engine = create_app_engine(settings.database_url)
    app_session_local = sessionmaker(
        bind=app_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    services = PlatformServices()
    collector_mgr = CollectorManager(
        session_factory=app_session_local,
        channels=settings.collector_channel_list,
        poll_seconds=settings.collector_poll_seconds,
        batch_limit=settings.collector_batch_limit,
        on_new_events=lambda db, evts: services.process_new_events(
            db, evts, trigger_source="live_collector"
        ),
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        init_db(app_engine)
        with app_session_local() as db:
            services.bootstrap(db)
            collector_mgr.ensure_channel_rows(db)

        if settings.collector_enabled:
            collector_mgr.start()

        logger.info(
            "ThreatHunt-X API initialized",
            extra={
                "extra_fields": {
                    "host": settings.host,
                    "port": settings.port,
                    "rules_loaded": len(services.detection_engine.rules),
                    "collector_enabled": settings.collector_enabled,
                }
            },
        )
        yield
        collector_mgr.stop()
        app_engine.dispose()
        logger.info("ThreatHunt-X API shut down cleanly")

    app_instance = FastAPI(
        title=settings.app_name,
        description="Automated Threat Hunting and Detection Engineering Platform",
        version=__version__,
        lifespan=lifespan,
    )

    def _get_app_db():
        db = app_session_local()
        try:
            yield db
        finally:
            db.close()

    app_instance.dependency_overrides[get_db] = _get_app_db

    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app_instance.state.services = services
    app_instance.state.collector_manager = collector_mgr

    for router in ALL_ROUTERS:
        app_instance.include_router(router)

    return app_instance


app = create_app()


if __name__ == "__main__":
    cfg = get_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, reload=False)
