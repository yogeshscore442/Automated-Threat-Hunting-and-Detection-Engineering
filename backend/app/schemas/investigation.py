"""Pydantic schemas for correlations, investigation cases, timelines, and reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CorrelationIncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    correlation_uid: str
    rule_name: str
    title: str
    description: str
    hostname: str
    username: str | None = None
    severity: str
    risk_score: float
    risk_breakdown: dict[str, Any]
    alert_uids: list[str]
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    data_origin: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=256)
    description: str = ""
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    assignee: str = "SOC Analyst"
    alert_uids: list[str] = Field(default_factory=list)
    correlation_uid: str | None = None


class CaseUpdateRequest(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_progress|contained|closed)$")
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    assignee: str | None = None
    conclusion: str | None = None
    recommendations: list[str] | None = None


class CaseNoteCreate(BaseModel):
    author: str = "SOC Analyst"
    content: str = Field(min_length=1)


class CaseNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    author: str
    content: str
    created_at: datetime


class TimelineEntryCreate(BaseModel):
    event_time: datetime
    entry_type: str = "analyst_action"
    title: str
    details: str = ""
    mitre_technique: str | None = None


class TimelineEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_time: datetime
    entry_type: str
    title: str
    details: str
    event_uid: str | None = None
    alert_uid: str | None = None
    mitre_technique: str | None = None
    data_origin: str


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_uid: str
    title: str
    description: str
    severity: str
    status: str
    assignee: str
    hostname: str | None = None
    username: str | None = None
    risk_score: float
    mitre_techniques: list[str]
    conclusion: str | None = None
    recommendations: list[str]
    created_at: datetime
    updated_at: datetime
    notes: list[CaseNoteOut] = Field(default_factory=list)
    timeline_entries: list[TimelineEntryOut] = Field(default_factory=list)


class ReportGenerateRequest(BaseModel):
    case_id: int
    report_format: str = Field(default="markdown", pattern="^(markdown|html|json)$")


class ReportRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    report_uid: str
    case_id: int
    title: str
    report_format: str
    file_path: str
    generated_at: datetime
