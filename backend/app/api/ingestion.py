"""Telemetry collector control, offline file ingestion, and dataset replay endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_collector_manager, get_services
from app.collectors import (
    CollectorManager,
    parse_csv_bytes,
    parse_evtx_bytes,
    parse_json_bytes,
    persist_ingestion_batch,
)
from app.config.logging_config import get_logger
from app.config.settings import get_settings
from app.database import get_db
from app.models.telemetry import IngestionBatch, IngestionError
from app.schemas.telemetry import (
    CollectorStatusResponse,
    DataOrigin,
    DatasetReplayRequest,
    IngestionBatchOut,
    IngestionErrorOut,
)
from app.services import PlatformServices

logger = get_logger(__name__)
router = APIRouter(prefix="/api", tags=["telemetry-ingestion"])


@router.get("/collectors/status", response_model=CollectorStatusResponse)
def collector_status(
    db: Session = Depends(get_db),
    collector_mgr: CollectorManager = Depends(get_collector_manager),
) -> dict[str, Any]:
    return collector_mgr.get_status(db)


@router.post("/collectors/start", response_model=CollectorStatusResponse)
def start_collector(
    db: Session = Depends(get_db),
    collector_mgr: CollectorManager = Depends(get_collector_manager),
) -> dict[str, Any]:
    collector_mgr.start()
    return collector_mgr.get_status(db)


@router.post("/collectors/stop", response_model=CollectorStatusResponse)
def stop_collector(
    db: Session = Depends(get_db),
    collector_mgr: CollectorManager = Depends(get_collector_manager),
) -> dict[str, Any]:
    collector_mgr.stop()
    return collector_mgr.get_status(db)


@router.post("/collectors/poll")
def poll_collectors_now(
    db: Session = Depends(get_db),
    collector_mgr: CollectorManager = Depends(get_collector_manager),
) -> dict[str, Any]:
    poll_results = collector_mgr.poll_once()
    return {
        "poll_results": poll_results,
        "collector": collector_mgr.get_status(db),
    }


@router.post("/ingestion/upload")
async def upload_telemetry_file(
    file: UploadFile = File(...),
    data_origin: DataOrigin = Form(default="replayed_dataset"),
    run_detection: bool = Form(default=True),
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> dict[str, Any]:
    settings = get_settings()
    filename = Path(file.filename or "upload.json").name
    ext = Path(filename).suffix.lower()
    if ext not in {".evtx", ".json", ".jsonl", ".ndjson", ".csv"}:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext}'. Supported: .evtx, .json, .jsonl, .csv",
        )

    content = await file.read()
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds max size limit")

    if ext == ".evtx":
        parsed = parse_evtx_bytes(content)
        src_type = "evtx"
        origin: DataOrigin = "offline_evtx"
    elif ext == ".csv":
        parsed = parse_csv_bytes(content, data_origin=data_origin, dataset_label=filename)
        src_type = "csv"
        origin = data_origin
    else:
        parsed = parse_json_bytes(content, data_origin=data_origin, dataset_label=filename)
        src_type = "json"
        origin = data_origin

    batch, new_events = persist_ingestion_batch(
        db,
        source_type=src_type,
        source_name=filename,
        data_origin=origin,
        parsed=parsed,
    )
    det_summary = services.process_new_events(
        db,
        new_events,
        run_detection=run_detection,
        run_correlation=run_detection,
        trigger_source=f"upload:{filename}",
    )
    return {
        "batch": IngestionBatchOut.model_validate(batch),
        "detection": det_summary,
    }


@router.get("/ingestion/datasets")
def list_available_datasets() -> list[dict[str, Any]]:
    datasets_dir = get_settings().resolved_datasets_dir
    manifests_dir = datasets_dir / "manifests"
    manifests_by_file: dict[str, dict[str, Any]] = {}

    if manifests_dir.exists():
        for mf in sorted(manifests_dir.glob("*.json")):
            try:
                m_data = json.loads(mf.read_text(encoding="utf-8"))
                if m_data.get("file"):
                    manifests_by_file[m_data["file"]] = m_data
            except Exception as exc:
                logger.debug("Skipped unreadable dataset manifest", extra={"extra_fields": {"file": str(mf), "error": str(exc)}})

    results: list[dict[str, Any]] = []
    for sub in ("synthetic", "benign"):
        sub_dir = datasets_dir / sub
        if not sub_dir.exists():
            continue
        for f in sorted(sub_dir.iterdir()):
            if f.suffix.lower() in {".json", ".jsonl", ".csv", ".evtx"}:
                rel = f"{sub}/{f.name}"
                manifest = manifests_by_file.get(rel, {})
                results.append(
                    {
                        "dataset_name": rel,
                        "category": sub,
                        "format": f.suffix.lstrip(".").lower(),
                        "size_bytes": f.stat().st_size,
                        "title": manifest.get("title", f.stem),
                        "description": manifest.get("description", ""),
                        "data_origin": manifest.get(
                            "data_origin", "synthetic" if sub == "synthetic" else "replayed_dataset"
                        ),
                        "expected_detections": manifest.get("expected_detections", []),
                    }
                )
    return results


@router.post("/ingestion/replay")
def replay_dataset(
    req: DatasetReplayRequest,
    db: Session = Depends(get_db),
    services: PlatformServices = Depends(get_services),
) -> dict[str, Any]:
    datasets_dir = get_settings().resolved_datasets_dir
    target_path = (datasets_dir / req.dataset_name).resolve()
    # Prevent path traversal outside datasets directory
    if datasets_dir.resolve() not in target_path.parents or not target_path.exists():
        raise HTTPException(status_code=404, detail=f"Dataset '{req.dataset_name}' not found")

    ext = target_path.suffix.lower()
    raw_bytes = target_path.read_bytes()
    origin: DataOrigin = "synthetic" if "synthetic" in req.dataset_name else "replayed_dataset"

    if ext == ".evtx":
        parsed = parse_evtx_bytes(raw_bytes)
        src_type = "evtx"
        origin = "offline_evtx"
    elif ext == ".csv":
        parsed = parse_csv_bytes(raw_bytes, data_origin=origin, dataset_label=req.dataset_name)
        src_type = "csv"
    else:
        parsed = parse_json_bytes(raw_bytes, data_origin=origin, dataset_label=req.dataset_name)
        src_type = "dataset"

    batch, new_events = persist_ingestion_batch(
        db,
        source_type=src_type,
        source_name=req.dataset_name,
        data_origin=origin,
        parsed=parsed,
    )
    det_summary = services.process_new_events(
        db,
        new_events,
        run_detection=req.run_detection,
        run_correlation=req.run_correlation,
        trigger_source=f"replay:{req.dataset_name}",
    )
    return {
        "batch": IngestionBatchOut.model_validate(batch),
        "detection": det_summary,
    }


@router.get("/ingestion/batches", response_model=list[IngestionBatchOut])
def list_ingestion_batches(
    limit: int = 50, db: Session = Depends(get_db)
) -> list[IngestionBatch]:
    return list(
        db.scalars(
            select(IngestionBatch).order_by(IngestionBatch.started_at.desc()).limit(min(limit, 200))
        ).all()
    )


@router.get("/ingestion/errors", response_model=list[IngestionErrorOut])
def list_ingestion_errors(
    limit: int = 100, db: Session = Depends(get_db)
) -> list[IngestionError]:
    return list(
        db.scalars(
            select(IngestionError).order_by(IngestionError.created_at.desc()).limit(min(limit, 500))
        ).all()
    )
