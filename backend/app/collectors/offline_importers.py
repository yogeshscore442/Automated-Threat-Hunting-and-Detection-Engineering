"""Offline telemetry importers for EVTX, JSON/JSONL, and CSV datasets."""

from __future__ import annotations

import csv
import io
import json
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.logging_config import get_logger
from app.models.telemetry import IngestionBatch, IngestionError, NormalizedEvent
from app.normalizers import NormalizationError, normalize_raw_record
from app.parsers import EventParsingError
from app.schemas.telemetry import CanonicalEventSchema, DataOrigin

logger = get_logger(__name__)


@dataclass
class ParseBatchOutput:
    events: list[CanonicalEventSchema]
    errors: list[dict[str, Any]]
    total_records: int


def parse_evtx_bytes(file_bytes: bytes) -> ParseBatchOutput:
    """Parse binary Windows .evtx bytes via python-evtx safely into canonical events."""
    try:
        import Evtx.Evtx as evtx
    except ImportError as exc:
        raise RuntimeError("python-evtx is required to import .evtx files") from exc

    events: list[CanonicalEventSchema] = []
    errors: list[dict[str, Any]] = []
    total = 0
    now_utc = datetime.now(UTC)

    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        tmp.write(file_bytes)
        tmp_path = Path(tmp.name)

    try:
        with evtx.Evtx(str(tmp_path)) as log:
            for idx, record in enumerate(log.records()):
                total += 1
                xml_str = ""
                try:
                    xml_str = record.xml()
                    evt = normalize_raw_record(
                        xml_str,
                        data_origin="offline_evtx",
                        ingested_at=now_utc,
                    )
                    events.append(evt)
                except Exception as exc:
                    errors.append(
                        {
                            "record_index": idx,
                            "error_type": type(exc).__name__,
                            "error_message": str(exc),
                            "raw_snippet": xml_str[:400] if xml_str else None,
                        }
                    )
    except Exception as exc:
        raise ValueError(f"Invalid or corrupted EVTX binary file: {exc}") from exc
    finally:
        tmp_path.unlink(missing_ok=True)

    return ParseBatchOutput(events=events, errors=errors, total_records=total)


def parse_json_bytes(
    file_bytes: bytes,
    *,
    data_origin: DataOrigin = "replayed_dataset",
    dataset_label: str | None = None,
) -> ParseBatchOutput:
    """Parse JSON array, wrapped {events: [...]}, or NDJSON/JSONL bytes."""
    text = file_bytes.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return ParseBatchOutput(events=[], errors=[], total_records=0)

    raw_items: list[tuple[int, Any]] = []
    errors: list[dict[str, Any]] = []

    if text.startswith("[") or text.startswith("{"):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list):
                raw_items = list(enumerate(loaded))
            elif isinstance(loaded, dict):
                if isinstance(loaded.get("events"), list):
                    raw_items = list(enumerate(loaded["events"]))
                elif isinstance(loaded.get("data"), list):
                    raw_items = list(enumerate(loaded["data"]))
                else:
                    # Single JSON event object or check if it's JSONL starting with '{'
                    raw_items = [(0, loaded)]
            else:
                errors.append(
                    {
                        "record_index": 0,
                        "error_type": "ValueError",
                        "error_message": "Top-level JSON must be an array, {events: []}, or event object",
                        "raw_snippet": text[:400],
                    }
                )
        except json.JSONDecodeError:
            # Fallback to JSONL line-by-line parsing
            for idx, line in enumerate(text.splitlines()):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    raw_items.append((idx, json.loads(stripped)))
                except json.JSONDecodeError as line_exc:
                    errors.append(
                        {
                            "record_index": idx,
                            "error_type": "JSONDecodeError",
                            "error_message": str(line_exc),
                            "raw_snippet": stripped[:400],
                        }
                    )
    else:
        for idx, line in enumerate(text.splitlines()):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw_items.append((idx, json.loads(stripped)))
            except json.JSONDecodeError as line_exc:
                errors.append(
                    {
                        "record_index": idx,
                        "error_type": "JSONDecodeError",
                        "error_message": str(line_exc),
                        "raw_snippet": stripped[:400],
                    }
                )

    events: list[CanonicalEventSchema] = []
    now_utc = datetime.now(UTC)

    for idx, item in raw_items:
        try:
            evt = normalize_raw_record(
                item,
                data_origin=data_origin,
                dataset_label=dataset_label,
                ingested_at=now_utc,
            )
            events.append(evt)
        except (EventParsingError, NormalizationError, Exception) as exc:
            errors.append(
                {
                    "record_index": idx,
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "raw_snippet": json.dumps(item, default=str)[:400],
                }
            )

    total = len(raw_items) + len([e for e in errors if e["error_type"] == "JSONDecodeError"])
    return ParseBatchOutput(events=events, errors=errors, total_records=max(total, len(events) + len(errors)))


def parse_csv_bytes(
    file_bytes: bytes,
    *,
    data_origin: DataOrigin = "replayed_dataset",
    dataset_label: str | None = None,
) -> ParseBatchOutput:
    """Parse CSV telemetry export into canonical events."""
    text = file_bytes.decode("utf-8-sig", errors="replace")
    if not text.strip():
        return ParseBatchOutput(events=[], errors=[], total_records=0)

    reader = csv.DictReader(io.StringIO(text))
    events: list[CanonicalEventSchema] = []
    errors: list[dict[str, Any]] = []
    total = 0
    now_utc = datetime.now(UTC)

    for idx, row in enumerate(reader):
        total += 1
        cleaned_row = {k: (v if v != "" else None) for k, v in row.items() if k is not None}
        try:
            evt = normalize_raw_record(
                cleaned_row,
                data_origin=data_origin,
                dataset_label=dataset_label,
                ingested_at=now_utc,
            )
            events.append(evt)
        except (EventParsingError, NormalizationError, Exception) as exc:
            errors.append(
                {
                    "record_index": idx,
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "raw_snippet": json.dumps(cleaned_row, default=str)[:400],
                }
            )

    return ParseBatchOutput(events=events, errors=errors, total_records=total)


def persist_ingestion_batch(
    db: Session,
    *,
    source_type: str,
    source_name: str,
    data_origin: DataOrigin,
    parsed: ParseBatchOutput,
) -> tuple[IngestionBatch, list[NormalizedEvent]]:
    """Persist valid normalized events (deduplicating by event_uid) and record errors separately."""
    batch = IngestionBatch(
        source_type=source_type,
        source_name=source_name,
        data_origin=data_origin,
        total_records=parsed.total_records,
        started_at=datetime.now(UTC),
    )
    db.add(batch)
    db.flush()

    candidate_uids = [e.event_uid for e in parsed.events]
    existing_uids: set[str] = set()
    if candidate_uids:
        # Query in chunks to stay well under SQLite variable limits
        for i in range(0, len(candidate_uids), 400):
            chunk = candidate_uids[i : i + 400]
            rows = db.scalars(
                select(NormalizedEvent.event_uid).where(NormalizedEvent.event_uid.in_(chunk))
            ).all()
            existing_uids.update(rows)

    seen_in_batch: set[str] = set()
    new_orm_events: list[NormalizedEvent] = []
    duplicate_count = 0

    for evt in parsed.events:
        if evt.event_uid in existing_uids or evt.event_uid in seen_in_batch:
            duplicate_count += 1
            continue
        seen_in_batch.add(evt.event_uid)
        orm_evt = NormalizedEvent(
            event_uid=evt.event_uid,
            timestamp=evt.timestamp,
            ingested_at=evt.ingested_at,
            event_id=evt.event_id,
            source=evt.source,
            channel=evt.channel,
            hostname=evt.hostname,
            username=evt.username,
            process_name=evt.process_name,
            process_path=evt.process_path,
            normalized_process_path=evt.normalized_process_path,
            process_id=evt.process_id,
            process_guid=evt.process_guid,
            parent_process_name=evt.parent_process_name,
            parent_process_path=evt.parent_process_path,
            parent_process_guid=evt.parent_process_guid,
            command_line=evt.command_line,
            source_ip=evt.source_ip,
            destination_ip=evt.destination_ip,
            destination_port=evt.destination_port,
            file_path=evt.file_path,
            normalized_file_path=evt.normalized_file_path,
            file_hashes=evt.file_hashes,
            registry_path=evt.registry_path,
            dns_query=evt.dns_query,
            logon_type=evt.logon_type,
            target_username=evt.target_username,
            service_name=evt.service_name,
            task_name=evt.task_name,
            event_record_id=evt.event_record_id,
            data_origin=evt.data_origin,
            dataset_label=evt.dataset_label,
            batch_id=batch.id,
            provider_fields=evt.provider_fields,
            raw_event=evt.raw_event,
            mitre_techniques=evt.mitre_techniques,
        )
        db.add(orm_evt)
        new_orm_events.append(orm_evt)

    for err in parsed.errors:
        db.add(
            IngestionError(
                batch_id=batch.id,
                source_name=source_name,
                record_index=err.get("record_index"),
                error_type=err.get("error_type", "IngestionError"),
                error_message=err.get("error_message", "Unknown parsing error"),
                raw_snippet=err.get("raw_snippet"),
            )
        )

    batch.ingested_count = len(new_orm_events)
    batch.duplicate_count = duplicate_count
    batch.error_count = len(parsed.errors)
    batch.status = "completed_with_errors" if parsed.errors else "completed"
    batch.completed_at = datetime.now(UTC)
    db.commit()

    for orm_evt in new_orm_events:
        db.refresh(orm_evt)

    logger.info(
        "Persisted ingestion batch",
        extra={
            "extra_fields": {
                "batch_id": batch.id,
                "source_type": source_type,
                "source_name": source_name,
                "data_origin": data_origin,
                "ingested": batch.ingested_count,
                "duplicates": batch.duplicate_count,
                "errors": batch.error_count,
            }
        },
    )
    return batch, new_orm_events
