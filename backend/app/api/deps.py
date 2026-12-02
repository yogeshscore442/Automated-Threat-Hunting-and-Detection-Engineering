"""FastAPI dependency helpers for accessing shared platform services."""

from __future__ import annotations

from fastapi import Request

from app.collectors import CollectorManager
from app.services import PlatformServices


def get_services(request: Request) -> PlatformServices:
    return request.app.state.services


def get_collector_manager(request: Request) -> CollectorManager:
    return request.app.state.collector_manager
