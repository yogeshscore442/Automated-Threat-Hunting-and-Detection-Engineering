"""SQLAlchemy ORM models for normalized telemetry, checkpoints, health, and ingestion errors."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class IngestionBatch(Base):
    """Audit record for each live poll batch or offline dataset import."""

    __tablename__ = "ingestion_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)  # live_windows, evtx, json, csv, dataset
    source_name: Mapped[str] = mapped_column(String(256), nullable=False)
    data_origin: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    total_records: Mapped[int] = mapped_column(Integer, default=0)
    ingested_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32), default="completed")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    errors: Mapped[list[IngestionError]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )


class IngestionError(Base):
    """Records malformed or unparseable records separately without aborting ingestion."""

    __tablename__ = "ingestion_errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_batches.id", ondelete="CASCADE"), nullable=True, index=True
    )
    source_name: Mapped[str] = mapped_column(String(256), nullable=False)
    record_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_type: Mapped[str] = mapped_column(String(64), nullable=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    batch: Mapped[IngestionBatch | None] = relationship(back_populates="errors")


class NormalizedEvent(Base):
    """Canonical normalized security telemetry event."""

    __tablename__ = "normalized_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)

    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    process_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    normalized_process_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    process_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_guid: Mapped[str | None] = mapped_column(String(64), nullable=True)

    parent_process_name: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    parent_process_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    parent_process_guid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)

    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)

    file_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    normalized_file_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_hashes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    registry_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    dns_query: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    logon_type: Mapped[str | None] = mapped_column(String(32), nullable=True)

    target_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    service_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    task_name: Mapped[str | None] = mapped_column(String(256), nullable=True)

    event_record_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    data_origin: Mapped[str] = mapped_column(String(32), nullable=False, default="synthetic", index=True)
    dataset_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_batches.id", ondelete="SET NULL"), nullable=True
    )

    provider_fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    raw_event: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)

    __table_args__ = (
        Index("ix_events_host_time", "hostname", "timestamp"),
        Index("ix_events_source_eid", "source", "event_id"),
    )


class CollectorCheckpoint(Base):
    """Persistent incremental bookmark per Windows Event Log channel."""

    __tablename__ = "collector_checkpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    last_record_id: Mapped[int] = mapped_column(Integer, default=0)
    last_event_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    total_collected: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class CollectorHealth(Base):
    """Live health and error diagnostics per collector channel."""

    __tablename__ = "collector_health"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="idle")
    last_poll_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    events_ingested: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
