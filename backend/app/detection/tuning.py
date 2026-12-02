"""Detection tuning and false-positive allowlist engine."""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.logging_config import get_logger
from app.models.detection import TuningRuleRecord

logger = get_logger(__name__)


def _match_condition_value(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    actual_str = str(actual).lower()
    if isinstance(expected, list):
        return any(_match_condition_value(actual, item) for item in expected)
    exp_str = str(expected).lower()
    if "*" in exp_str or "?" in exp_str:
        return fnmatch.fnmatchcase(actual_str, exp_str)
    return actual_str == exp_str


def evaluate_tuning_rules(
    db: Session,
    *,
    rule_id: str,
    event_fields: dict[str, Any],
) -> tuple[bool, str | None]:
    """Check enabled tuning rules for a matching suppression condition."""
    tuning_rows = db.scalars(
        select(TuningRuleRecord).where(
            TuningRuleRecord.enabled.is_(True),
            TuningRuleRecord.target_rule_id.in_(["*", rule_id]),
        )
    ).all()

    for tr in tuning_rows:
        conds = tr.conditions or {}
        if not conds:
            continue
        all_match = True
        for field_key, expected_val in conds.items():
            # Support canonical attributes, Sigma field aliases, and provider_fields
            actual_val = event_fields.get(field_key)
            if actual_val is None:
                actual_val = (event_fields.get("provider_fields") or {}).get(field_key)
            if actual_val is None and field_key.lower() in {"sourceimage", "image"}:
                actual_val = event_fields.get("process_path")
            if actual_val is None and field_key.lower() == "targetobject":
                actual_val = event_fields.get("registry_path")
            if not _match_condition_value(actual_val, expected_val):
                all_match = False
                break
        if all_match:
            tr.match_count += 1
            return True, f"[{tr.tuning_id}] {tr.name}: {tr.reason}"

    return False, None


def sync_tuning_files_to_db(db: Session, tuning_dir: Path) -> int:
    """Load YAML tuning allowlists from rules/tuning/ into SQLite."""
    if not tuning_dir.exists():
        return 0
    synced = 0
    for yaml_path in sorted(tuning_dir.glob("*.y*ml")):
        try:
            data = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
            items = data.get("tuning_rules") if isinstance(data, dict) else data
            if not isinstance(items, list):
                items = [data] if isinstance(data, dict) and data.get("tuning_id") else []
            for item in items:
                tid = item.get("tuning_id")
                if not tid:
                    continue
                existing = db.scalar(
                    select(TuningRuleRecord).where(TuningRuleRecord.tuning_id == tid)
                )
                if existing:
                    continue
                db.add(
                    TuningRuleRecord(
                        tuning_id=tid,
                        name=item.get("name", tid),
                        target_rule_id=item.get("target_rule_id", "*"),
                        reason=item.get("reason", "Allowlisted operational activity"),
                        author=item.get("author", "ThreatHunt-X"),
                        conditions=item.get("conditions", {}),
                        enabled=bool(item.get("enabled", True)),
                    )
                )
                synced += 1
        except Exception as exc:
            logger.warning(
                "Failed loading tuning file",
                extra={"extra_fields": {"path": str(yaml_path), "error": str(exc)}},
            )
    db.commit()
    return synced
