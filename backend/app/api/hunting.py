"""Threat hunting query and hypothesis endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_services
from app.database import get_db
from app.models.investigation import HuntExecution
from app.schemas.hunting import (
    HuntExecutionOut,
    HuntHypothesisOut,
    HuntQueryRequest,
    HuntResultResponse,
)
from app.services import PlatformServices

router = APIRouter(prefix="/api/hunting", tags=["threat-hunting"])


@router.get("/hypotheses", response_model=list[HuntHypothesisOut])
def list_hypotheses(services: PlatformServices = Depends(get_services)) -> list[HuntHypothesisOut]:
    return services.hunting_engine.load_hypotheses()


@router.post("/hypotheses/{hypothesis_id}/run", response_model=HuntResultResponse)
def run_hypothesis(
    hypothesis_id: str,
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> dict[str, Any]:
    hyp = services.hunting_engine.get_hypothesis(hypothesis_id)
    if not hyp:
        raise HTTPException(status_code=404, detail="Hunting hypothesis not found")
    req = HuntQueryRequest(
        title=hyp.title,
        hypothesis_id=hyp.hypothesis_id,
        **hyp.query_params,
    )
    return services.hunting_engine.execute_hunt(db, req)


@router.post("/query", response_model=HuntResultResponse)
def execute_hunt_query(
    req: HuntQueryRequest,
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> dict[str, Any]:
    return services.hunting_engine.execute_hunt(db, req)


@router.get("/history", response_model=list[HuntExecutionOut])
def list_hunt_history(limit: int = 50, db: Session = Depends(get_db)) -> list[HuntExecution]:
    return list(
        db.scalars(
            select(HuntExecution).order_by(HuntExecution.executed_at.desc()).limit(min(limit, 200))
        ).all()
    )
