"""Pydantic schemas for detection rules, alerts, and tuning rules."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DetectionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    title: str
    description: str
    author: str
    status: str
    version: str
    severity: str
    enabled: bool
    file_path: str
    logsource: dict[str, Any]
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    false_positives: list[str]
    investigation_steps: list[str]
    required_telemetry: list[str]
    references: list[str]
    is_valid: bool
    validation_error: str | None = None
    hit_count: int
    last_executed_at: datetime | None = None
    created_date: str | None = None
    modified_date: str | None = None
    raw_yaml: str | None = None


class RuleToggleRequest(BaseModel):
    enabled: bool


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alert_uid: str
    rule_id: str
    rule_title: str
    severity: str
    confidence: str
    status: str
    event_uid: str
    related_event_uids: list[str]
    hostname: str
    username: str | None = None
    data_origin: str
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    risk_score: float
    risk_breakdown: dict[str, Any]
    matched_fields: dict[str, Any]
    summary: str
    suppressed: bool
    suppression_reason: str | None = None
    analyst_notes: str | None = None
    correlation_id: str | None = None
    case_id: int | None = None
    event_timestamp: datetime
    created_at: datetime


class AlertUpdateRequest(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(open|investigating|true_positive|false_positive|benign_admin|closed)$",
    )
    analyst_notes: str | None = None
    case_id: int | None = None


class TuningRuleCreate(BaseModel):
    name: str = Field(min_length=3, max_length=256)
    target_rule_id: str = Field(default="*", min_length=1, max_length=128)
    reason: str = Field(min_length=3)
    author: str = "SOC Analyst"
    conditions: dict[str, Any]


class TuningRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    tuning_id: str
    name: str
    target_rule_id: str
    reason: str
    author: str
    conditions: dict[str, Any]
    enabled: bool
    match_count: int
    created_at: datetime


class DetectionRunResponse(BaseModel):
    events_evaluated: int
    rules_evaluated: int
    alerts_generated: int
    alerts_suppressed: int
    correlations_created: int
    duration_ms: float
