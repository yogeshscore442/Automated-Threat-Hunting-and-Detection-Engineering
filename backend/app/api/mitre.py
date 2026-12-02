"""MITRE ATT&CK coverage matrix endpoint."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.intelligence.mitre import MITRE_TACTIC_ORDER, MITRE_TECHNIQUES
from app.models.detection import DetectionAlert, DetectionRuleRecord

router = APIRouter(prefix="/api/mitre", tags=["mitre"])


@router.get("/matrix")
def mitre_coverage_matrix(db: Session = Depends(get_db)) -> dict[str, Any]:
    rules = list(db.scalars(select(DetectionRuleRecord)).all())
    alerts = list(
        db.scalars(select(DetectionAlert).where(DetectionAlert.suppressed.is_(False))).all()
    )

    rules_by_tech: dict[str, list[dict[str, str]]] = {}
    for r in rules:
        if not r.enabled or not r.is_valid:
            continue
        for tid in r.mitre_techniques or []:
            rules_by_tech.setdefault(tid.upper(), []).append(
                {"rule_id": r.rule_id, "title": r.title, "severity": r.severity}
            )

    alert_counts: Counter[str] = Counter()
    for a in alerts:
        for tid in a.mitre_techniques or []:
            alert_counts[tid.upper()] += 1

    tactics_columns: dict[str, list[dict[str, Any]]] = {t: [] for t in MITRE_TACTIC_ORDER}
    for tid, info in MITRE_TECHNIQUES.items():
        col = tactics_columns.setdefault(info.tactic, [])
        mapped_rules = rules_by_tech.get(tid, [])
        col.append(
            {
                "technique_id": info.technique_id,
                "name": info.name,
                "tactic": info.tactic,
                "description": info.description,
                "mitigations": list(info.mitigations),
                "data_sources": list(info.data_sources),
                "rule_count": len(mapped_rules),
                "rules": mapped_rules,
                "alert_count": alert_counts.get(tid, 0),
                "covered": len(mapped_rules) > 0,
            }
        )

    total_techniques = len(MITRE_TECHNIQUES)
    covered_techniques = sum(
        1 for tid in MITRE_TECHNIQUES if len(rules_by_tech.get(tid, [])) > 0
    )

    return {
        "tactic_order": MITRE_TACTIC_ORDER,
        "columns": tactics_columns,
        "summary": {
            "total_catalog_techniques": total_techniques,
            "covered_techniques": covered_techniques,
            "coverage_percent": round(
                (covered_techniques / total_techniques) * 100.0, 1
            )
            if total_techniques
            else 0.0,
            "total_active_alerts_mapped": sum(alert_counts.values()),
        },
    }
