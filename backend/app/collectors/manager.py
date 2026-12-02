"""Background collector manager coordinating polling, checkpoints, health, and graceful shutdown."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.collectors.offline_importers import ParseBatchOutput, persist_ingestion_batch
from app.collectors.windows_live import WindowsLiveCollector, is_windows_admin
from app.config.logging_config import get_logger
from app.models.telemetry import CollectorCheckpoint, CollectorHealth, NormalizedEvent

logger = get_logger(__name__)


class CollectorManager:
    """Manages incremental live collection across configured Windows Event Log channels."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        channels: list[str],
        *,
        poll_seconds: int = 15,
        batch_limit: int = 200,
        collector: WindowsLiveCollector | None = None,
        on_new_events: Callable[[Session, list[NormalizedEvent]], None] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.channels = channels
        self.poll_seconds = max(3, poll_seconds)
        self.batch_limit = max(1, batch_limit)
        self.collector = collector or WindowsLiveCollector()
        self.on_new_events = on_new_events

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def ensure_channel_rows(self, db: Session) -> None:
        for ch in self.channels:
            if not db.scalar(select(CollectorCheckpoint).where(CollectorCheckpoint.channel == ch)):
                db.add(CollectorCheckpoint(channel=ch, last_record_id=0, total_collected=0))
            if not db.scalar(select(CollectorHealth).where(CollectorHealth.channel == ch)):
                db.add(CollectorHealth(channel=ch, status="idle"))
        db.commit()

    def poll_once(self) -> dict[str, dict[str, object]]:
        """Execute a single incremental poll cycle across all configured channels."""
        results_summary: dict[str, dict[str, object]] = {}
        with self._lock, self.session_factory() as db:
            self.ensure_channel_rows(db)
            for ch in self.channels:
                cp = db.scalar(select(CollectorCheckpoint).where(CollectorCheckpoint.channel == ch))
                health = db.scalar(select(CollectorHealth).where(CollectorHealth.channel == ch))
                if cp is None or health is None:
                    raise RuntimeError(f"Missing collector state rows for channel '{ch}'")

                now_utc = datetime.now(UTC)
                health.last_poll_at = now_utc

                poll_res = self.collector.poll_channel(
                    ch,
                    after_record_id=cp.last_record_id,
                    limit=self.batch_limit,
                )
                health.status = poll_res.status

                if poll_res.status == "healthy":
                    health.last_success_at = now_utc
                    health.last_error = None
                    health.consecutive_failures = 0

                    parse_errors = [
                        {
                            "record_index": idx,
                            "error_type": "LiveParseError",
                            "error_message": msg,
                            "raw_snippet": snippet,
                        }
                        for idx, msg, snippet in poll_res.parse_errors
                    ]
                    if poll_res.events or parse_errors:
                        parsed_out = ParseBatchOutput(
                            events=poll_res.events,
                            errors=parse_errors,
                            total_records=len(poll_res.events) + len(parse_errors),
                        )
                        batch, new_orm_events = persist_ingestion_batch(
                            db,
                            source_type="live_windows",
                            source_name=ch,
                            data_origin="live_windows",
                            parsed=parsed_out,
                        )
                        cp.last_record_id = max(cp.last_record_id, poll_res.max_record_id)
                        if poll_res.events:
                            cp.last_event_timestamp = max(e.timestamp for e in poll_res.events)
                        cp.total_collected += batch.ingested_count
                        health.events_ingested += batch.ingested_count

                        if new_orm_events and self.on_new_events:
                            try:
                                self.on_new_events(db, new_orm_events)
                            except Exception as exc:
                                logger.error(
                                    "Post-collection detection hook failed",
                                    extra={"extra_fields": {"channel": ch, "error": str(exc)}},
                                )
                        ingested = batch.ingested_count
                    else:
                        ingested = 0

                    results_summary[ch] = {
                        "status": "healthy",
                        "ingested": ingested,
                        "last_record_id": cp.last_record_id,
                    }
                else:
                    health.last_error = poll_res.error_message
                    health.consecutive_failures += 1
                    results_summary[ch] = {
                        "status": poll_res.status,
                        "ingested": 0,
                        "error": poll_res.error_message,
                        "last_record_id": cp.last_record_id,
                    }
                db.commit()

        return results_summary

    def _run_loop(self) -> None:
        logger.info("Background Windows telemetry collector started")
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                logger.error("Collector poll loop exception", extra={"extra_fields": {"error": str(exc)}})
            self._stop_event.wait(self.poll_seconds)
        logger.info("Background Windows telemetry collector stopped gracefully")

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="ThreatHuntCollector", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        if not self.is_running:
            return
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        with self.session_factory() as db:
            health_rows = db.scalars(select(CollectorHealth)).all()
            for row in health_rows:
                if row.status == "healthy":
                    row.status = "stopped"
            db.commit()

    def get_status(self, db: Session) -> dict[str, object]:
        self.ensure_channel_rows(db)
        health_rows = db.scalars(select(CollectorHealth).order_by(CollectorHealth.channel)).all()
        checkpoints = {
            cp.channel: cp.last_record_id
            for cp in db.scalars(select(CollectorCheckpoint)).all()
        }
        return {
            "running": self.is_running,
            "poll_seconds": self.poll_seconds,
            "batch_limit": self.batch_limit,
            "is_admin": is_windows_admin(),
            "channels": [
                {
                    "channel": h.channel,
                    "status": h.status,
                    "last_poll_at": h.last_poll_at,
                    "last_success_at": h.last_success_at,
                    "last_error": h.last_error,
                    "consecutive_failures": h.consecutive_failures,
                    "events_ingested": h.events_ingested,
                    "last_record_id": checkpoints.get(h.channel, 0),
                }
                for h in health_rows
            ],
        }
