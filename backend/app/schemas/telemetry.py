"""Pydantic schemas for normalized events, collector health, and ingestion batches."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

DataOrigin = Literal["live_windows", "offline_evtx", "replayed_dataset", "synthetic"]


class CanonicalEventSchema(BaseModel):
    """Canonical normalized security telemetry schema."""

    model_config = ConfigDict(from_attributes=True)

    event_uid: str
    timestamp: datetime
    ingested_at: datetime
    event_id: int
    source: str
    channel: str
    hostname: str
    username: str | None = None

    process_name: str | None = None
    process_path: str | None = None
    normalized_process_path: str | None = None
    process_id: int | None = None
    process_guid: str | None = None

    parent_process_name: str | None = None
    parent_process_path: str | None = None
    parent_process_guid: str | None = None
    command_line: str | None = None

    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None

    file_path: str | None = None
    normalized_file_path: str | None = None
    file_hashes: dict[str, str] = Field(default_factory=dict)
    registry_path: str | None = None
    dns_query: str | None = None
    logon_type: str | None = None

    target_username: str | None = None
    service_name: str | None = None
    task_name: str | None = None

    event_record_id: int | None = None
    data_origin: DataOrigin = "synthetic"
    dataset_label: str | None = None
    provider_fields: dict[str, Any] = Field(default_factory=dict)
    raw_event: dict[str, Any] = Field(default_factory=dict)
    mitre_techniques: list[str] = Field(default_factory=list)


class EventListResponse(BaseModel):
    total: int
    items: list[CanonicalEventSchema]


class CollectorHealthOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    channel: str
    status: str
    last_poll_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    events_ingested: int = 0
    last_record_id: int = 0


class CollectorStatusResponse(BaseModel):
    running: bool
    poll_seconds: int
    batch_limit: int
    is_admin: bool
    channels: list[CollectorHealthOut]


class IngestionBatchOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_type: str
    source_name: str
    data_origin: str
    total_records: int
    ingested_count: int
    duplicate_count: int
    error_count: int
    status: str
    started_at: datetime
    completed_at: datetime | None = None


class IngestionErrorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    batch_id: int | None = None
    source_name: str
    record_index: int | None = None
    error_type: str
    error_message: str
    raw_snippet: str | None = None
    created_at: datetime


class DatasetReplayRequest(BaseModel):
    dataset_name: str
    run_detection: bool = True
    run_correlation: bool = True
