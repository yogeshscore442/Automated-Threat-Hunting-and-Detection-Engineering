"""Canonical event normalizer turning heterogeneous raw logs into validated events."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from app.parsers import (
    EventParsingError,
    extract_filename,
    extract_powershell_fields,
    extract_security_fields,
    extract_sysmon_fields,
    parse_sysmon_hashes,
    parse_windows_event_xml,
    safe_int,
)
from app.schemas.telemetry import CanonicalEventSchema, DataOrigin


class NormalizationError(ValueError):
    """Raised when an event lacks required schema fields or has invalid types."""


_WIN_MULTI_SLASH_RE = re.compile(r"(?<!^)\\{2,}")


def normalize_windows_path(path_value: str | None) -> str | None:
    """Normalize Windows paths consistently while preserving original value separately."""
    if not path_value or not isinstance(path_value, str):
        return None
    cleaned = path_value.strip().strip('"').replace("/", "\\")
    if not cleaned:
        return None
    cleaned = _WIN_MULTI_SLASH_RE.sub(r"\\", cleaned)
    return cleaned.lower()


def normalize_timestamp_utc(value: Any) -> datetime:
    """Parse ISO-8601, Windows space-separated, or epoch timestamps into UTC datetime."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if not isinstance(value, str) or not value.strip():
        raise NormalizationError("Missing or empty timestamp")

    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    # Handle 7-digit fractional seconds from Windows Event XML (e.g. .1234567+00:00)
    raw = re.sub(r"\.(\d{6})\d+", r".\1", raw)

    try:
        dt = datetime.fromisoformat(raw)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=UTC)
        except ValueError:
            continue

    raise NormalizationError(f"Unrecognized timestamp format: {value!r}")


def _infer_source_and_channel(
    source: str | None, channel: str | None, provider_name: str | None, event_id: int
) -> tuple[str, str]:
    src = (source or "").strip()
    chn = (channel or "").strip()
    prov = (provider_name or "").strip()

    combined = f"{src} {chn} {prov}".lower()
    if "sysmon" in combined:
        return "Sysmon", chn or "Microsoft-Windows-Sysmon/Operational"
    if "powershell" in combined:
        return "PowerShell", chn or "Microsoft-Windows-PowerShell/Operational"
    if "security" in combined or event_id in {4624, 4625, 4648, 4672, 4688, 4697, 4698, 4719, 4720, 4726, 4732, 4740, 1102}:
        return src or "Security", chn or "Security"
    if src and chn:
        return src, chn
    return src or prov or "Windows", chn or "System"


def compute_deterministic_event_uid(
    *,
    source: str,
    channel: str,
    hostname: str,
    event_id: int,
    timestamp: datetime,
    event_record_id: int | None,
    raw_event: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 UID for deduplication across re-polls and re-imports."""
    raw_digest = hashlib.sha256(
        json.dumps(raw_event, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:24]
    basis = (
        f"{source}|{channel}|{hostname.lower()}|{event_id}|"
        f"{timestamp.isoformat()}|{event_record_id if event_record_id is not None else ''}|{raw_digest}"
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


def normalize_raw_record(
    raw_input: str | dict[str, Any],
    *,
    data_origin: DataOrigin = "synthetic",
    dataset_label: str | None = None,
    ingested_at: datetime | None = None,
) -> CanonicalEventSchema:
    """Normalize XML string, parsed Windows Event XML dict, or flat JSON/CSV dict into CanonicalEventSchema."""
    now_utc = ingested_at or datetime.now(UTC)

    if isinstance(raw_input, str):
        parsed = parse_windows_event_xml(raw_input)
        raw_payload: dict[str, Any] = parsed
    elif isinstance(raw_input, dict):
        raw_payload = dict(raw_input)
    else:
        raise NormalizationError(f"Unsupported event input type: {type(raw_input).__name__}")

    # Branch 1: Windows Event XML structure (System + EventData)
    if "System" in raw_payload and isinstance(raw_payload["System"], dict):
        sys_sec = raw_payload["System"]
        evt_sec = raw_payload.get("EventData") or {}
        if not isinstance(evt_sec, dict):
            raise EventParsingError("EventData section must be a mapping")

        event_id = safe_int(sys_sec.get("EventID"))
        if event_id is None:
            raise NormalizationError("Missing or invalid System.EventID")

        ts_raw = sys_sec.get("TimeCreated") or evt_sec.get("UtcTime")
        timestamp = normalize_timestamp_utc(ts_raw)
        hostname = str(sys_sec.get("Computer") or "").strip()
        if not hostname:
            raise NormalizationError("Missing System.Computer hostname")

        source, channel = _infer_source_and_channel(
            sys_sec.get("ProviderName"),
            sys_sec.get("Channel"),
            sys_sec.get("ProviderName"),
            event_id,
        )
        record_id = safe_int(sys_sec.get("EventRecordID"))

        if source == "Sysmon":
            extracted = extract_sysmon_fields(event_id, evt_sec)
        elif source == "PowerShell":
            extracted = extract_powershell_fields(event_id, evt_sec)
        elif source == "Security":
            extracted = extract_security_fields(event_id, evt_sec)
        else:
            extracted = {"provider_fields": evt_sec}
    else:
        # Branch 2: Flat JSON / CSV / Canonical-like dictionary
        event_id = safe_int(
            raw_payload.get("event_id")
            or raw_payload.get("EventID")
            or raw_payload.get("Id")
        )
        if event_id is None:
            raise NormalizationError("Missing or invalid event_id")

        ts_raw = (
            raw_payload.get("timestamp")
            or raw_payload.get("UtcTime")
            or raw_payload.get("TimeCreated")
            or raw_payload.get("@timestamp")
        )
        timestamp = normalize_timestamp_utc(ts_raw)

        hostname = str(
            raw_payload.get("hostname")
            or raw_payload.get("Computer")
            or raw_payload.get("host")
            or ""
        ).strip()
        if not hostname:
            raise NormalizationError("Missing hostname/Computer field")

        source, channel = _infer_source_and_channel(
            raw_payload.get("source") or raw_payload.get("Source"),
            raw_payload.get("channel") or raw_payload.get("Channel"),
            raw_payload.get("ProviderName"),
            event_id,
        )
        record_id = safe_int(raw_payload.get("event_record_id") or raw_payload.get("EventRecordID"))

        # Run provider-specific extractor first if EventData-style keys exist, then overlay canonical keys
        if source == "Sysmon":
            extracted = extract_sysmon_fields(event_id, raw_payload)
        elif source == "PowerShell":
            extracted = extract_powershell_fields(event_id, raw_payload)
        elif source == "Security":
            extracted = extract_security_fields(event_id, raw_payload)
        else:
            extracted = {}

        # Overlay explicit canonical keys if provided in JSON/CSV
        for key in (
            "username",
            "process_name",
            "process_path",
            "process_guid",
            "parent_process_name",
            "parent_process_path",
            "parent_process_guid",
            "command_line",
            "source_ip",
            "destination_ip",
            "file_path",
            "registry_path",
            "dns_query",
            "logon_type",
            "target_username",
            "service_name",
            "task_name",
        ):
            if raw_payload.get(key) not in (None, ""):
                extracted[key] = raw_payload[key]

        if raw_payload.get("process_id") not in (None, ""):
            extracted["process_id"] = safe_int(raw_payload.get("process_id"))
        if raw_payload.get("destination_port") not in (None, ""):
            extracted["destination_port"] = safe_int(raw_payload.get("destination_port"))
        if raw_payload.get("file_hashes"):
            extracted["file_hashes"] = parse_sysmon_hashes(raw_payload.get("file_hashes"))

    process_path = extracted.get("process_path")
    parent_path = extracted.get("parent_process_path")
    file_path = extracted.get("file_path")

    process_name = extracted.get("process_name") or extract_filename(process_path)
    parent_name = extracted.get("parent_process_name") or extract_filename(parent_path)

    # Preserve raw_event dict without losing original input
    raw_to_store = raw_payload if "raw_event" not in raw_payload else raw_payload["raw_event"]
    if not isinstance(raw_to_store, dict):
        raw_to_store = raw_payload

    event_uid = raw_payload.get("event_uid") or compute_deterministic_event_uid(
        source=source,
        channel=channel,
        hostname=hostname,
        event_id=event_id,
        timestamp=timestamp,
        event_record_id=record_id,
        raw_event=raw_to_store,
    )

    return CanonicalEventSchema(
        event_uid=str(event_uid),
        timestamp=timestamp,
        ingested_at=now_utc,
        event_id=event_id,
        source=source,
        channel=channel,
        hostname=hostname,
        username=extracted.get("username"),
        process_name=process_name,
        process_path=process_path,
        normalized_process_path=normalize_windows_path(process_path),
        process_id=extracted.get("process_id"),
        process_guid=extracted.get("process_guid"),
        parent_process_name=parent_name,
        parent_process_path=parent_path,
        parent_process_guid=extracted.get("parent_process_guid"),
        command_line=extracted.get("command_line"),
        source_ip=extracted.get("source_ip"),
        destination_ip=extracted.get("destination_ip"),
        destination_port=extracted.get("destination_port"),
        file_path=file_path,
        normalized_file_path=normalize_windows_path(file_path),
        file_hashes=extracted.get("file_hashes") or {},
        registry_path=extracted.get("registry_path"),
        dns_query=extracted.get("dns_query"),
        logon_type=str(extracted["logon_type"]) if extracted.get("logon_type") is not None else None,
        target_username=extracted.get("target_username"),
        service_name=extracted.get("service_name"),
        task_name=extracted.get("task_name"),
        event_record_id=record_id,
        data_origin=data_origin,
        dataset_label=dataset_label,
        provider_fields=extracted.get("provider_fields") or {},
        raw_event=raw_to_store,
        mitre_techniques=list(raw_payload.get("mitre_techniques") or []),
    )
