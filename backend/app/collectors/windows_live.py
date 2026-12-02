"""Windows Event Log live telemetry collector using Windows EvtQuery API."""

from __future__ import annotations

import ctypes
import platform
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from app.config.logging_config import get_logger
from app.normalizers import NormalizationError, normalize_raw_record
from app.parsers import EventParsingError
from app.schemas.telemetry import CanonicalEventSchema

logger = get_logger(__name__)


@dataclass
class ChannelPollResult:
    channel: str
    status: str  # healthy | permission_denied | unavailable | error
    events: list[CanonicalEventSchema]
    max_record_id: int
    error_message: str | None = None
    parse_errors: list[tuple[int, str, str]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.parse_errors is None:
            self.parse_errors = []


class EventXmlReader(Protocol):
    """Abstraction over Windows EvtQuery so collector logic can be tested cleanly."""

    def fetch_channel_xml(
        self, channel: str, after_record_id: int, limit: int
    ) -> list[str]:
        ...


class ChannelAccessDeniedError(PermissionError):
    """Raised when the current user lacks permissions to read a Windows Event Log channel."""


class ChannelUnavailableError(FileNotFoundError):
    """Raised when a Windows Event Log channel does not exist on the host."""


def is_windows_admin() -> bool:
    """Return True only if running elevated on Windows."""
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class PyWin32EventXmlReader:
    """Reads live Windows Event Log XML records via win32evtlog.EvtQuery."""

    def fetch_channel_xml(
        self, channel: str, after_record_id: int, limit: int
    ) -> list[str]:
        if platform.system() != "Windows":
            raise ChannelUnavailableError("Windows Event Log API is only available on Windows")

        try:
            import pywintypes
            import win32evtlog
        except ImportError as exc:
            raise RuntimeError("pywin32 is required for live Windows Event Log collection") from exc

        if after_record_id > 0:
            query = f"*[System[EventRecordID > {int(after_record_id)}]]"
            flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection
        else:
            # On initial poll without checkpoint, read most recent N events so startup stays bounded
            query = "*"
            flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection

        try:
            handle = win32evtlog.EvtQuery(channel, flags, query)
        except pywintypes.error as exc:
            winerr = getattr(exc, "winerror", None)
            msg = str(exc)
            if winerr == 5 or "access is denied" in msg.lower():
                raise ChannelAccessDeniedError(
                    f"Access denied reading channel '{channel}'. "
                    "Administrator or Event Log Readers privileges are required; "
                    "offline EVTX/JSON/CSV replay remains available."
                ) from exc
            if winerr in (15007, 2, 15002) or "not found" in msg.lower():
                raise ChannelUnavailableError(f"Channel '{channel}' was not found on this host.") from exc
            raise RuntimeError(f"Failed to query channel '{channel}': {msg}") from exc

        xml_records: list[str] = []
        try:
            batch_size = max(1, min(limit, 100))
            while len(xml_records) < limit:
                remaining = limit - len(xml_records)
                events = win32evtlog.EvtNext(handle, min(batch_size, remaining), 1000, 0)
                if not events:
                    break
                for evt in events:
                    try:
                        xml_str = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
                        if xml_str:
                            xml_records.append(xml_str)
                    finally:
                        try:
                            evt.close()
                        except Exception as evt_close_exc:
                            logger.debug("EvtRender handle close ignored", extra={"extra_fields": {"error": str(evt_close_exc)}})
        finally:
            try:
                handle.close()
            except Exception as close_exc:
                logger.debug("EvtQuery handle close ignored", extra={"extra_fields": {"error": str(close_exc)}})

        # If we queried in reverse for initial bootstrap, reverse back into chronological order
        if after_record_id == 0 and len(xml_records) > 1:
            xml_records.reverse()
        return xml_records


class WindowsLiveCollector:
    """Polls configured Windows Event Log channels incrementally with checkpointing."""

    def __init__(self, reader: EventXmlReader | None = None) -> None:
        self.reader = reader or PyWin32EventXmlReader()

    def poll_channel(
        self,
        channel: str,
        *,
        after_record_id: int = 0,
        limit: int = 200,
    ) -> ChannelPollResult:
        try:
            xml_list = self.reader.fetch_channel_xml(channel, after_record_id, limit)
        except ChannelAccessDeniedError as exc:
            logger.warning(
                "Permission denied polling Windows Event Log channel",
                extra={"extra_fields": {"channel": channel, "error": str(exc)}},
            )
            return ChannelPollResult(
                channel=channel,
                status="permission_denied",
                events=[],
                max_record_id=after_record_id,
                error_message=str(exc),
            )
        except ChannelUnavailableError as exc:
            logger.warning(
                "Windows Event Log channel unavailable",
                extra={"extra_fields": {"channel": channel, "error": str(exc)}},
            )
            return ChannelPollResult(
                channel=channel,
                status="unavailable",
                events=[],
                max_record_id=after_record_id,
                error_message=str(exc),
            )
        except Exception as exc:
            logger.error(
                "Error polling Windows Event Log channel",
                extra={"extra_fields": {"channel": channel, "error": str(exc)}},
            )
            return ChannelPollResult(
                channel=channel,
                status="error",
                events=[],
                max_record_id=after_record_id,
                error_message=str(exc),
            )

        normalized_events: list[CanonicalEventSchema] = []
        parse_errors: list[tuple[int, str, str]] = []
        max_rec = after_record_id
        now_utc = datetime.now(UTC)

        for idx, xml_text in enumerate(xml_list):
            try:
                evt = normalize_raw_record(
                    xml_text,
                    data_origin="live_windows",
                    dataset_label=f"live:{channel}",
                    ingested_at=now_utc,
                )
                normalized_events.append(evt)
                if evt.event_record_id is not None and evt.event_record_id > max_rec:
                    max_rec = evt.event_record_id
            except (EventParsingError, NormalizationError) as exc:
                parse_errors.append((idx, str(exc), xml_text[:400]))

        return ChannelPollResult(
            channel=channel,
            status="healthy",
            events=normalized_events,
            max_record_id=max_rec,
            parse_errors=parse_errors,
        )
