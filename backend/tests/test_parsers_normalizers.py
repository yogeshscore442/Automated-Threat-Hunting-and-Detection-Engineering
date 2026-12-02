"""Tests for Windows XML parsing and canonical event normalization."""

from __future__ import annotations

from datetime import UTC

import pytest
from app.normalizers import (
    NormalizationError,
    normalize_raw_record,
    normalize_timestamp_utc,
    normalize_windows_path,
)
from app.parsers import EventParsingError, parse_windows_event_xml

SYSMON_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-12-02T10:15:30.1234567Z"/>
    <EventRecordID>1042</EventRecordID>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>WS-TEST-01</Computer>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-12-02 10:15:30.123</Data>
    <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
    <Data Name="ProcessId">3456</Data>
    <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -NoP -Command whoami</Data>
    <Data Name="User">CORP\\analyst</Data>
    <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
    <Data Name="Hashes">MD5=d41d8cd98f00b204e9800998ecf8427e,SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</Data>
  </EventData>
</Event>"""


def test_parse_and_normalize_sysmon_xml() -> None:
    parsed = parse_windows_event_xml(SYSMON_XML)
    assert parsed["System"]["EventID"] == "1"
    evt = normalize_raw_record(parsed, data_origin="live_windows")

    assert evt.source == "Sysmon"
    assert evt.event_id == 1
    assert evt.hostname == "WS-TEST-01"
    assert evt.username == "analyst"
    assert evt.process_name == "powershell.exe"
    assert evt.process_path == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert evt.normalized_process_path == "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe"
    assert evt.parent_process_name == "explorer.exe"
    assert evt.process_id == 3456
    assert evt.event_record_id == 1042
    assert evt.file_hashes["SHA256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert evt.timestamp.tzinfo == UTC
    assert evt.data_origin == "live_windows"


def test_deterministic_event_uid_for_duplicate_events() -> None:
    e1 = normalize_raw_record(SYSMON_XML, data_origin="offline_evtx")
    e2 = normalize_raw_record(SYSMON_XML, data_origin="offline_evtx")
    assert e1.event_uid == e2.event_uid


def test_normalize_powershell_4104() -> None:
    raw = {
        "event_id": 4104,
        "source": "PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "hostname": "LAPTOP-01",
        "timestamp": "2026-12-02T12:00:00+05:30",
        "ScriptBlockText": "Invoke-WebRequest http://example.com",
        "ContextInfo": "User = CORP\\dev_user\nHost Name = ConsoleHost",
    }
    evt = normalize_raw_record(raw, data_origin="replayed_dataset")
    assert evt.source == "PowerShell"
    assert evt.username == "dev_user"
    assert evt.timestamp.hour == 6 and evt.timestamp.minute == 30  # Converted +05:30 to UTC
    assert evt.command_line == "Invoke-WebRequest http://example.com"


def test_windows_path_normalization_preserves_unc_and_strips_quotes() -> None:
    assert normalize_windows_path('"C:/Users//Public/Test.exe"') == "c:\\users\\public\\test.exe"
    assert normalize_windows_path("\\\\fileserver\\share\\tool.exe") == "\\\\fileserver\\share\\tool.exe"


def test_malformed_and_incomplete_events_raise_explicit_errors() -> None:
    with pytest.raises(EventParsingError):
        parse_windows_event_xml("<NotAnEvent></NotAnEvent>")

    with pytest.raises(NormalizationError):
        normalize_raw_record({"hostname": "HOST1", "timestamp": "2026-12-02T10:00:00Z"})

    with pytest.raises(NormalizationError):
        normalize_raw_record({"event_id": 1, "timestamp": "2026-12-02T10:00:00Z"})

    with pytest.raises(NormalizationError):
        normalize_timestamp_utc("not-a-timestamp")
