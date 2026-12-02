"""Tests for live collector error/checkpoint handling and offline JSON/CSV/EVTX importers."""

from __future__ import annotations

from app.collectors import (
    ChannelAccessDeniedError,
    ChannelUnavailableError,
    CollectorManager,
    WindowsLiveCollector,
    parse_csv_bytes,
    parse_evtx_bytes,
    parse_json_bytes,
    persist_ingestion_batch,
)
from app.models.telemetry import CollectorHealth, IngestionError, NormalizedEvent
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker


class FakeEventXmlReader:
    def fetch_channel_xml(self, channel: str, after_record_id: int, limit: int) -> list[str]:
        if channel == "Security":
            raise ChannelAccessDeniedError("Access is denied.")
        if channel == "MissingChannel":
            raise ChannelUnavailableError("Channel not found.")
        if after_record_id >= 55:
            return []
        return [
            """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-PowerShell"/>
                <EventID>4104</EventID>
                <TimeCreated SystemTime="2026-12-02T11:00:00Z"/>
                <EventRecordID>55</EventRecordID>
                <Channel>Microsoft-Windows-PowerShell/Operational</Channel>
                <Computer>TEST-HOST</Computer>
              </System>
              <EventData>
                <Data Name="ScriptBlockText">Get-Date</Data>
              </EventData>
            </Event>"""
        ]


def test_live_collector_checkpoints_and_permission_denied_gracefully(db_session: Session) -> None:
    bind = db_session.get_bind()
    factory = sessionmaker(bind=bind, autoflush=False, autocommit=False, expire_on_commit=False)

    mgr = CollectorManager(
        session_factory=factory,
        channels=["Microsoft-Windows-PowerShell/Operational", "Security", "MissingChannel"],
        collector=WindowsLiveCollector(reader=FakeEventXmlReader()),
    )

    first = mgr.poll_once()
    assert first["Microsoft-Windows-PowerShell/Operational"]["status"] == "healthy"
    assert first["Microsoft-Windows-PowerShell/Operational"]["ingested"] == 1
    assert first["Microsoft-Windows-PowerShell/Operational"]["last_record_id"] == 55
    assert first["Security"]["status"] == "permission_denied"
    assert first["MissingChannel"]["status"] == "unavailable"

    # Re-polling should not duplicate events because checkpoint advanced to 55
    second = mgr.poll_once()
    assert second["Microsoft-Windows-PowerShell/Operational"]["ingested"] == 0

    health_sec = db_session.scalar(
        select(CollectorHealth).where(CollectorHealth.channel == "Security")
    )
    assert health_sec is not None and health_sec.consecutive_failures == 2


def test_json_and_csv_importers_with_malformed_rows_and_dedup(db_session: Session) -> None:
    ndjson = (
        b'{"event_id": 4624, "source": "Security", "hostname": "H1", "timestamp": "2026-12-02T10:00:00Z", "TargetUserName": "alice"}\n'
        b'{bad json line\n'
        b'{"event_id": 4625, "source": "Security", "hostname": "", "timestamp": "2026-12-02T10:01:00Z"}\n'
    )

    parsed = parse_json_bytes(ndjson, data_origin="replayed_dataset", dataset_label="test.jsonl")
    assert len(parsed.events) == 1
    assert len(parsed.errors) == 2

    batch1, new1 = persist_ingestion_batch(
        db_session,
        source_type="json",
        source_name="test.jsonl",
        data_origin="replayed_dataset",
        parsed=parsed,
    )
    assert batch1.ingested_count == 1
    assert batch1.error_count == 2
    assert len(new1) == 1
    assert len(db_session.scalars(select(IngestionError)).all()) == 2

    # Re-importing same file deduplicates
    batch2, new2 = persist_ingestion_batch(
        db_session,
        source_type="json",
        source_name="test.jsonl",
        data_origin="replayed_dataset",
        parsed=parsed,
    )
    assert batch2.ingested_count == 0
    assert batch2.duplicate_count == 1
    assert len(new2) == 0

    csv_bytes = (
        b"timestamp,event_id,source,channel,hostname,username,dns_query\n"
        b"2026-12-02T12:00:00Z,22,Sysmon,Microsoft-Windows-Sysmon/Operational,H2,bob,example.org\n"
    )
    csv_parsed = parse_csv_bytes(csv_bytes, data_origin="replayed_dataset")
    assert len(csv_parsed.events) == 1
    assert csv_parsed.events[0].dns_query == "example.org"
    assert db_session.scalar(select(NormalizedEvent.event_id)) == 4624


def test_evtx_importer_rejects_corrupt_binary_cleanly() -> None:
    import pytest

    with pytest.raises(ValueError, match="Invalid or corrupted EVTX"):
        parse_evtx_bytes(b"NOT_A_VALID_EVTX_HEADER")
