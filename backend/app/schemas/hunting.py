"""Pydantic schemas for threat hunting queries and hypotheses."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.telemetry import CanonicalEventSchema


class HuntQueryRequest(BaseModel):
    title: str = "Ad-hoc Threat Hunt"
    hypothesis_id: str | None = None
    hostname: str | None = None
    username: str | None = None
    event_id: int | None = None
    process_name: str | None = None
    parent_process_name: str | None = None
    file_hash: str | None = None
    file_path: str | None = None
    registry_path: str | None = None
    dns_query: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    mitre_technique: str | None = None
    source: str | None = None
    data_origin: str | None = None
    command_line_contains: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    limit: int = Field(default=100, ge=1, le=500)


class HuntHypothesisOut(BaseModel):
    hypothesis_id: str
    title: str
    description: str
    rationale: str
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    data_sources: list[str]
    query_params: dict[str, Any]
    expected_fp: list[str]
    investigation_guidance: list[str]


class HuntExecutionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    hunt_uid: str
    hypothesis_id: str | None = None
    title: str
    query_params: dict[str, Any]
    matched_count: int
    executed_by: str
    findings_summary: str | None = None
    executed_at: datetime


class HuntResultResponse(BaseModel):
    hunt_uid: str
    matched_count: int
    events: list[CanonicalEventSchema]
    summary_by_host: dict[str, int]
    summary_by_event_id: dict[str, int]
    executed_at: datetime
