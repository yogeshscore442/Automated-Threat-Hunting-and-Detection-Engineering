"""Safe XML parsing utilities for Windows Event Log and EVTX XML payloads."""

from __future__ import annotations

from typing import Any

from defusedxml import ElementTree as DefusedET


class EventParsingError(ValueError):
    """Raised when a raw telemetry record cannot be parsed into structured fields."""


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_windows_event_xml(xml_text: str) -> dict[str, Any]:
    """Parse a Windows Event XML string safely using defusedxml into a structured dictionary."""
    if not xml_text or not xml_text.strip():
        raise EventParsingError("Empty XML payload")

    try:
        root: Any = DefusedET.fromstring(xml_text)
    except Exception as exc:  # pragma: no cover - defensive parsing guard
        raise EventParsingError(f"Malformed Windows Event XML: {exc}") from exc

    if _strip_ns(root.tag) != "Event":
        raise EventParsingError(f"Unexpected root XML element: {root.tag}")

    system_data: dict[str, Any] = {}
    event_data: dict[str, Any] = {}
    user_data: dict[str, Any] = {}

    for child in root:
        section = _strip_ns(child.tag)
        if section == "System":
            for item in child:
                name = _strip_ns(item.tag)
                if name == "Provider":
                    system_data["ProviderName"] = item.attrib.get("Name")
                    system_data["ProviderGuid"] = item.attrib.get("Guid")
                elif name == "TimeCreated":
                    system_data["TimeCreated"] = item.attrib.get("SystemTime")
                elif name == "Security":
                    system_data["UserID"] = item.attrib.get("UserID")
                elif name == "Execution":
                    system_data["ExecutionProcessID"] = item.attrib.get("ProcessID")
                    system_data["ExecutionThreadID"] = item.attrib.get("ThreadID")
                elif name == "EventID":
                    system_data["EventID"] = (item.text or "").strip()
                    if "Qualifiers" in item.attrib:
                        system_data["Qualifiers"] = item.attrib["Qualifiers"]
                else:
                    system_data[name] = (item.text or "").strip() if item.text else None
        elif section == "EventData":
            unnamed_idx = 0
            for item in child:
                tag_name = _strip_ns(item.tag)
                if tag_name == "Data":
                    key = item.attrib.get("Name")
                    if not key:
                        key = f"Data_{unnamed_idx}"
                        unnamed_idx += 1
                    event_data[key] = item.text if item.text is not None else ""
                else:
                    event_data[tag_name] = item.text if item.text is not None else ""
        elif section == "UserData":
            for sub in child:
                sub_name = _strip_ns(sub.tag)
                sub_fields: dict[str, Any] = {}
                for field in sub:
                    sub_fields[_strip_ns(field.tag)] = field.text if field.text is not None else ""
                user_data[sub_name] = sub_fields

    return {
        "System": system_data,
        "EventData": event_data,
        "UserData": user_data,
    }
