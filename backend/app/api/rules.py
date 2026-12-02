"""Detection rule lifecycle, Sigma compatibility, execution, and tuning endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_services
from app.database import get_db
from app.detection import get_compatibility_matrix
from app.models.detection import DetectionRuleRecord, RuleExecutionLog, TuningRuleRecord
from app.schemas.detection import (
    DetectionRuleOut,
    DetectionRunResponse,
    RuleToggleRequest,
    TuningRuleCreate,
    TuningRuleOut,
)
from app.services import PlatformServices

router = APIRouter(prefix="/api", tags=["detection-rules"])


@router.get("/rules/compatibility")
def sigma_compatibility() -> dict[str, Any]:
    return get_compatibility_matrix()


@router.get("/rules", response_model=list[DetectionRuleOut])
def list_rules(db: Session = Depends(get_db)) -> list[DetectionRuleRecord]:
    return list(
        db.scalars(select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_id)).all()
    )


@router.post("/rules/reload", response_model=list[DetectionRuleOut])
def reload_rules(
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> list[DetectionRuleRecord]:
    services.bootstrap(db)
    return list(
        db.scalars(select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_id)).all()
    )


@router.post("/rules/run", response_model=DetectionRunResponse)
def run_detections_now(
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> dict[str, Any]:
    return services.run_detection_on_all_events(db)


@router.patch("/rules/{rule_id}", response_model=DetectionRuleOut)
def toggle_rule(
    rule_id: str,
    req: RuleToggleRequest,
    db: Session = Depends(get_db),
) -> DetectionRuleRecord:
    rule = db.scalar(select(DetectionRuleRecord).where(DetectionRuleRecord.rule_id == rule_id))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    if req.enabled and not rule.is_valid:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot enable invalid rule: {rule.validation_error}",
        )
    rule.enabled = req.enabled
    db.commit()
    db.refresh(rule)
    return rule


@router.get("/rules/executions")
def list_rule_executions(limit: int = 30, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(RuleExecutionLog).order_by(RuleExecutionLog.executed_at.desc()).limit(limit)
    ).all()
    return [
        {
            "id": r.id,
            "executed_at": r.executed_at,
            "events_evaluated": r.events_evaluated,
            "rules_evaluated": r.rules_evaluated,
            "alerts_generated": r.alerts_generated,
            "alerts_suppressed": r.alerts_suppressed,
            "duration_ms": r.duration_ms,
            "trigger_source": r.trigger_source,
        }
        for r in rows
    ]


@router.get("/tuning", response_model=list[TuningRuleOut])
def list_tuning_rules(db: Session = Depends(get_db)) -> list[TuningRuleRecord]:
    return list(
        db.scalars(select(TuningRuleRecord).order_by(TuningRuleRecord.created_at.desc())).all()
    )


@router.post("/tuning", response_model=TuningRuleOut)
def create_tuning_rule(
    req: TuningRuleCreate,
    db: Session = Depends(get_db),
) -> TuningRuleRecord:
    tid = f"tune-{uuid.uuid4().hex[:8]}"
    record = TuningRuleRecord(
        tuning_id=tid,
        name=req.name,
        target_rule_id=req.target_rule_id,
        reason=req.reason,
        author=req.author,
        conditions=req.conditions,
        enabled=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


@router.patch("/tuning/{tuning_id}", response_model=TuningRuleOut)
def toggle_tuning_rule(
    tuning_id: str,
    req: RuleToggleRequest,
    db: Session = Depends(get_db),
) -> TuningRuleRecord:
    tr = db.scalar(select(TuningRuleRecord).where(TuningRuleRecord.tuning_id == tuning_id))
    if not tr:
        raise HTTPException(status_code=404, detail="Tuning rule not found")
    tr.enabled = req.enabled
    db.commit()
    db.refresh(tr)
    return tr
