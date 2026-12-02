"""Provider-specific field extraction for Windows Security, Sysmon, and PowerShell events."""

from __future__ import annotations

import re
from pathlib import PureWindowsPath
from typing import Any

SUPPORTED_SECURITY_EVENT_IDS = {
    4624, 4625, 4648, 4672, 4688, 4697, 4698, 4719, 4720, 4726, 4732, 4740, 1102
}
SUPPORTED_SYSMON_EVENT_IDS = {1, 3, 5, 7, 8, 10, 11, 12, 13, 14, 15, 22, 23, 25, 26}
SUPPORTED_POWERSHELL_EVENT_IDS = {4103, 4104}

_CONTEXT_USER_RE = re.compile(r"User\s*=\s*([^\r\n]+)", re.IGNORECASE)


def parse_sysmon_hashes(hashes_val: Any) -> dict[str, str]:
    """Parse Sysmon 'MD5=...,SHA256=...' string or dict into a clean mapping."""
    if isinstance(hashes_val, dict):
        return {str(k).upper(): str(v).strip() for k, v in hashes_val.items() if v}
    if not isinstance(hashes_val, str) or not hashes_val.strip():
        return {}
    result: dict[str, str] = {}
    for part in hashes_val.split(","):
        if "=" in part:
            algo, digest = part.split("=", 1)
            algo_clean = algo.strip().upper()
            digest_clean = digest.strip()
            if algo_clean and digest_clean:
                result[algo_clean] = digest_clean
    return result


def extract_filename(path_val: str | None) -> str | None:
    if not path_val or not isinstance(path_val, str):
        return None
    cleaned = path_val.strip()
    if not cleaned:
        return None
    if "\\" in cleaned or "/" in cleaned:
        return PureWindowsPath(cleaned.replace("/", "\\")).name or cleaned
    return cleaned


def safe_int(val: Any) -> int | None:
    if val is None or val == "" or val == "-":
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        return None


def _clean_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s == "-":
        return None
    return s


def extract_security_fields(event_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical fields from Windows Security EventData."""
    subject_user = _clean_str(data.get("SubjectUserName"))
    target_user = _clean_str(data.get("TargetUserName"))
    username = target_user if event_id in {4624, 4625, 4648, 4672, 4720, 4726, 4740} and target_user else subject_user or target_user

    proc_path = _clean_str(data.get("NewProcessName") or data.get("ProcessName") or data.get("CallerProcessName"))
    parent_path = _clean_str(data.get("ParentProcessName"))

    out: dict[str, Any] = {
        "username": username,
        "target_username": target_user,
        "process_path": proc_path,
        "process_name": extract_filename(proc_path),
        "process_id": safe_int(data.get("NewProcessId") or data.get("ProcessId")),
        "parent_process_path": parent_path,
        "parent_process_name": extract_filename(parent_path),
        "command_line": _clean_str(data.get("CommandLine")),
        "source_ip": _clean_str(data.get("IpAddress")),
        "destination_port": safe_int(data.get("IpPort")),
        "logon_type": _clean_str(data.get("LogonType")),
        "service_name": _clean_str(data.get("ServiceName")),
        "task_name": _clean_str(data.get("TaskName")),
        "provider_fields": {
            k: v
            for k, v in data.items()
            if k
            in {
                "SubjectUserName",
                "SubjectDomainName",
                "TargetUserName",
                "TargetDomainName",
                "TargetSid",
                "MemberName",
                "MemberSid",
                "PrivilegeList",
                "Status",
                "SubStatus",
                "FailureReason",
                "AuthenticationPackageName",
                "WorkstationName",
                "ServiceFileName",
                "ServiceType",
                "ServiceStartType",
                "AuditPolicyChanges",
                "CategoryId",
                "SubcategoryId",
                "TaskContent",
                "TokenElevationType",
            }
            and v not in (None, "", "-")
        },
    }
    return out


def extract_sysmon_fields(event_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical fields from Sysmon Operational EventData."""
    proc_path = _clean_str(data.get("Image") or data.get("SourceImage"))
    parent_path = _clean_str(data.get("ParentImage"))
    file_path = _clean_str(data.get("TargetFilename") or data.get("ImageLoaded"))
    hashes = parse_sysmon_hashes(data.get("Hashes"))

    user_val = _clean_str(data.get("User"))
    if user_val and "\\" in user_val:
        username = user_val.split("\\", 1)[1]
    else:
        username = user_val

    out: dict[str, Any] = {
        "username": username,
        "process_path": proc_path,
        "process_name": extract_filename(proc_path),
        "process_id": safe_int(data.get("ProcessId") or data.get("SourceProcessId")),
        "process_guid": _clean_str(data.get("ProcessGuid") or data.get("SourceProcessGuid")),
        "parent_process_path": parent_path,
        "parent_process_name": extract_filename(parent_path),
        "parent_process_guid": _clean_str(data.get("ParentProcessGuid")),
        "command_line": _clean_str(data.get("CommandLine")),
        "source_ip": _clean_str(data.get("SourceIp")),
        "destination_ip": _clean_str(data.get("DestinationIp")),
        "destination_port": safe_int(data.get("DestinationPort")),
        "file_path": file_path,
        "file_hashes": hashes,
        "registry_path": _clean_str(data.get("TargetObject")),
        "dns_query": _clean_str(data.get("QueryName")),
        "provider_fields": {
            k: v
            for k, v in data.items()
            if k
            in {
                "RuleName",
                "UtcTime",
                "ParentCommandLine",
                "CurrentDirectory",
                "IntegrityLevel",
                "LogonId",
                "User",
                "SourceImage",
                "TargetImage",
                "TargetProcessId",
                "TargetProcessGUID",
                "GrantedAccess",
                "CallTrace",
                "StartAddress",
                "StartModule",
                "StartFunction",
                "Details",
                "EventType",
                "NewName",
                "QueryStatus",
                "QueryResults",
                "Protocol",
                "Initiated",
                "DestinationHostname",
                "ImageLoaded",
                "Signed",
                "Signature",
                "SignatureStatus",
                "Type",
                "IsExecutable",
                "Archived",
            }
            and v not in (None, "", "-")
        },
    }
    return out


def extract_powershell_fields(event_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical fields from PowerShell Operational (4103/4104) EventData."""
    script_block = _clean_str(data.get("ScriptBlockText"))
    payload = _clean_str(data.get("Payload"))
    context_info = _clean_str(data.get("ContextInfo"))

    username = _clean_str(data.get("User"))
    if not username and context_info:
        match = _CONTEXT_USER_RE.search(context_info)
        if match:
            raw_u = match.group(1).strip()
            username = raw_u.split("\\", 1)[1] if "\\" in raw_u else raw_u

    return {
        "username": username,
        "process_name": "powershell.exe",
        "command_line": script_block or payload,
        "file_path": _clean_str(data.get("Path")),
        "provider_fields": {
            k: v
            for k, v in {
                "ScriptBlockText": script_block,
                "ScriptBlockId": _clean_str(data.get("ScriptBlockId")),
                "MessageNumber": safe_int(data.get("MessageNumber")),
                "MessageTotal": safe_int(data.get("MessageTotal")),
                "Payload": payload,
                "ContextInfo": context_info,
                "Path": _clean_str(data.get("Path")),
            }.items()
            if v is not None
        },
    }
