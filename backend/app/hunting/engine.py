"""Safe, parameterized threat hunting engine with prebuilt hunting hypotheses."""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import Text, cast, select
from sqlalchemy.orm import Session

from app.models.investigation import HuntExecution
from app.models.telemetry import NormalizedEvent
from app.schemas.hunting import HuntHypothesisOut, HuntQueryRequest


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class ThreatHuntingEngine:
    """Executes parameterized historical telemetry hunts and prebuilt hypotheses."""

    def __init__(self, hypotheses_file: Path) -> None:
        self.hypotheses_file = hypotheses_file

    def load_hypotheses(self) -> list[HuntHypothesisOut]:
        if not self.hypotheses_file.exists():
            return []
        data = yaml.safe_load(self.hypotheses_file.read_text(encoding="utf-8")) or {}
        raw_list = data.get("hypotheses") or []
        return [HuntHypothesisOut(**item) for item in raw_list]

    def get_hypothesis(self, hypothesis_id: str) -> HuntHypothesisOut | None:
        for h in self.load_hypotheses():
            if h.hypothesis_id == hypothesis_id:
                return h
        return None

    def execute_hunt(
        self,
        db: Session,
        req: HuntQueryRequest,
        *,
        executed_by: str = "SOC Analyst",
    ) -> dict[str, Any]:
        """Run a strictly parameterized SQLAlchemy query across historical NormalizedEvent rows."""
        stmt = select(NormalizedEvent)

        if req.hostname:
            stmt = stmt.where(
                NormalizedEvent.hostname.ilike(f"%{_escape_like(req.hostname)}%", escape="\\")
            )
        if req.username:
            stmt = stmt.where(
                NormalizedEvent.username.ilike(f"%{_escape_like(req.username)}%", escape="\\")
            )
        if req.event_id is not None:
            stmt = stmt.where(NormalizedEvent.event_id == req.event_id)
        if req.process_name:
            stmt = stmt.where(
                NormalizedEvent.process_name.ilike(
                    f"%{_escape_like(req.process_name)}%", escape="\\"
                )
            )
        if req.parent_process_name:
            stmt = stmt.where(
                NormalizedEvent.parent_process_name.ilike(
                    f"%{_escape_like(req.parent_process_name)}%", escape="\\"
                )
            )
        if req.file_hash:
            stmt = stmt.where(
                cast(NormalizedEvent.file_hashes, Text).ilike(
                    f"%{_escape_like(req.file_hash)}%", escape="\\"
                )
            )
        if req.file_path:
            stmt = stmt.where(
                NormalizedEvent.file_path.ilike(f"%{_escape_like(req.file_path)}%", escape="\\")
            )
        if req.registry_path:
            stmt = stmt.where(
                NormalizedEvent.registry_path.ilike(
                    f"%{_escape_like(req.registry_path)}%", escape="\\"
                )
            )
        if req.dns_query:
            stmt = stmt.where(
                NormalizedEvent.dns_query.ilike(f"%{_escape_like(req.dns_query)}%", escape="\\")
            )
        if req.source_ip:
            stmt = stmt.where(NormalizedEvent.source_ip == req.source_ip.strip())
        if req.destination_ip:
            stmt = stmt.where(NormalizedEvent.destination_ip == req.destination_ip.strip())
        if req.mitre_technique:
            stmt = stmt.where(
                cast(NormalizedEvent.mitre_techniques, Text).ilike(
                    f"%{_escape_like(req.mitre_technique.upper())}%", escape="\\"
                )
            )
        if req.source:
            stmt = stmt.where(NormalizedEvent.source.ilike(req.source.strip()))
        if req.data_origin:
            stmt = stmt.where(NormalizedEvent.data_origin == req.data_origin.strip())
        if req.command_line_contains:
            stmt = stmt.where(
                NormalizedEvent.command_line.ilike(
                    f"%{_escape_like(req.command_line_contains)}%", escape="\\"
                )
            )
        if req.start_time:
            stmt = stmt.where(NormalizedEvent.timestamp >= req.start_time)
        if req.end_time:
            stmt = stmt.where(NormalizedEvent.timestamp <= req.end_time)

        stmt = stmt.order_by(NormalizedEvent.timestamp.desc()).limit(req.limit)
        events = list(db.scalars(stmt).all())

        host_counts = dict(Counter(e.hostname for e in events))
        eid_counts = dict(Counter(str(e.event_id) for e in events))

        hunt_uid = f"HUNT-{uuid.uuid4().hex[:10].upper()}"
        executed_at = datetime.now(UTC)
        summary = (
            f"Matched {len(events)} event(s) across {len(host_counts)} host(s)."
            if events
            else "No matching telemetry events observed for the specified filters."
        )

        db.add(
            HuntExecution(
                hunt_uid=hunt_uid,
                hypothesis_id=req.hypothesis_id,
                title=req.title,
                query_params=req.model_dump(mode="json", exclude_none=True),
                matched_count=len(events),
                executed_by=executed_by,
                findings_summary=summary,
                executed_at=executed_at,
            )
        )
        db.commit()

        return {
            "hunt_uid": hunt_uid,
            "matched_count": len(events),
            "events": events,
            "summary_by_host": host_counts,
            "summary_by_event_id": eid_counts,
            "executed_at": executed_at,
        }
