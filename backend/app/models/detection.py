"""SQLAlchemy ORM models for detection rules, alerts, rule executions, and tuning allowlists."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base
from app.models.telemetry import utcnow


class DetectionRuleRecord(Base):
    """Persisted metadata and lifecycle state for Sigma/custom detection rules."""

    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    author: Mapped[str] = mapped_column(String(128), default="ThreatHunt-X")
    status: Mapped[str] = mapped_column(String(32), default="stable")
    version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    severity: Mapped[str] = mapped_column(String(32), default="medium", index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    logsource: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)
    mitre_tactics: Mapped[list[str]] = mapped_column(JSON, default=list)
    false_positives: Mapped[list[str]] = mapped_column(JSON, default=list)
    investigation_steps: Mapped[list[str]] = mapped_column(JSON, default=list)
    required_telemetry: Mapped[list[str]] = mapped_column(JSON, default=list)
    references: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_valid: Mapped[bool] = mapped_column(Boolean, default=True)
    validation_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=0)
    last_executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    modified_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_yaml: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DetectionAlert(Base):
    """Generated security alert with explainable risk scoring and analyst triage status."""

    __tablename__ = "detection_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(32), default="suspicious")  # indicator | suspicious | high_confidence
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)

    event_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    related_event_uids: Mapped[list[str]] = mapped_column(JSON, default=list)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    data_origin: Mapped[str] = mapped_column(String(32), nullable=False, default="synthetic", index=True)

    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)
    mitre_tactics: Mapped[list[str]] = mapped_column(JSON, default=list)

    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    matched_fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    summary: Mapped[str] = mapped_column(Text, nullable=False)

    suppressed: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    suppression_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    case_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True, index=True
    )

    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class RuleExecutionLog(Base):
    """Audit trail of detection engine runs."""

    __tablename__ = "rule_execution_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    events_evaluated: Mapped[int] = mapped_column(Integer, default=0)
    rules_evaluated: Mapped[int] = mapped_column(Integer, default=0)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0)
    alerts_suppressed: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    trigger_source: Mapped[str] = mapped_column(String(64), default="manual")


class TuningRuleRecord(Base):
    """Allowlist / suppression tuning rules to eliminate verified false positives."""

    __tablename__ = "tuning_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tuning_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    target_rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)  # '*' or specific rule_id
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    author: Mapped[str] = mapped_column(String(128), default="SOC Analyst")
    conditions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    match_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
