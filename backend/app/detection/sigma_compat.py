"""Sigma compatibility matrix and strict rule validator backed by pySigma."""

from __future__ import annotations

from typing import Any

from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "re",
    "cased",
    "base64",
    "windash",
    "cidr",
}

UNSUPPORTED_MODIFIERS = {
    "base64offset",
    "utf16le",
    "utf16be",
    "utf16",
    "wide",
    "fieldref",
    "expand",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
}

SUPPORTED_PRODUCTS = {"windows", "threathunt"}

SUPPORTED_LOGSOURCE_CATEGORIES = {
    "process_creation",
    "network_connection",
    "file_event",
    "registry_event",
    "registry_set",
    "registry_add",
    "registry_delete",
    "dns_query",
    "process_access",
    "ps_script",
    "ps_module",
    "process_tampering",
    "image_load",
    "create_remote_thread",
}

SUPPORTED_LOGSOURCE_SERVICES = {"security", "sysmon", "powershell"}


class RuleValidationError(ValueError):
    """Raised when a detection rule violates schema requirements or uses unsupported Sigma features."""


def get_compatibility_matrix() -> dict[str, Any]:
    """Return the transparent, tested Sigma feature support matrix."""
    return {
        "engine": "ThreatHunt-X Sigma-Compatible Evaluator + pySigma Validator",
        "supported_features": [
            "Core metadata (title, id, status, description, author, date, modified, references, tags, level, falsepositives)",
            "Logsource routing: Windows Security, Sysmon, and PowerShell channels + standard categories",
            "String modifiers: contains, startswith, endswith, all, re (regex), cased, base64, windash, cidr",
            "Wildcards: * and ? glob patterns",
            "Boolean condition expressions: and, or, not, parentheses, '1 of <sel*>', 'all of <sel*>', '1 of them', 'all of them'",
            "Multi-selection detections and keyword lists",
            "ThreatHunt-X temporal aggregation extension (timeframe_seconds, group_by, min_count, distinct_field, sequence)",
        ],
        "partially_supported_features": [
            {
                "feature": "logsource.category",
                "status": "partial",
                "detail": "Supports 14 Windows telemetry categories mapped to Security/Sysmon/PowerShell Event IDs.",
            },
            {
                "feature": "Legacy Sigma pipe aggregations (| count() > N)",
                "status": "partial",
                "detail": "Represented via explicit ThreatHunt-X 'aggregation' block rather than raw pipe syntax.",
            },
        ],
        "unsupported_features_rejected_explicitly": [
            "base64offset modifier",
            "utf16le / utf16be / wide encoding modifiers",
            "fieldref and expand modifiers",
            "Legacy Sigma v1 'near' operator and statistical pipe functions (stdev, avg, sum, min, max)",
            "Non-Windows logsource products (e.g., linux, aws, zeek)",
        ],
    }


def validate_sigma_yaml_dict(raw_dict: dict[str, Any], raw_yaml: str) -> SigmaRule:
    """Validate rule schema, required ThreatHunt-X metadata, pySigma parsing, and feature compatibility."""
    if not isinstance(raw_dict, dict):
        raise RuleValidationError("Rule YAML must deserialize to a mapping")

    required_top = ("id", "title", "description", "author", "status", "logsource", "detection", "level")
    for field in required_top:
        if not raw_dict.get(field):
            raise RuleValidationError(f"Missing required rule field: '{field}'")

    if not raw_dict.get("falsepositives"):
        raise RuleValidationError("Rule must document at least one 'falsepositives' scenario")

    logsource = raw_dict.get("logsource") or {}
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()
    category = str(logsource.get("category") or "").lower()

    if product and product not in SUPPORTED_PRODUCTS:
        raise RuleValidationError(
            f"Unsupported logsource.product '{product}'. Only Windows/ThreatHunt-X rules are supported."
        )
    if service and service not in SUPPORTED_LOGSOURCE_SERVICES:
        raise RuleValidationError(
            f"Unsupported logsource.service '{service}'. Supported: {sorted(SUPPORTED_LOGSOURCE_SERVICES)}"
        )
    if category and category not in SUPPORTED_LOGSOURCE_CATEGORIES:
        raise RuleValidationError(
            f"Unsupported logsource.category '{category}'. Supported: {sorted(SUPPORTED_LOGSOURCE_CATEGORIES)}"
        )
    if not service and not category:
        raise RuleValidationError("logsource must specify either 'service' or 'category'")

    detection = raw_dict.get("detection") or {}
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleValidationError("detection block must include 'condition'")

    cond_str = str(detection["condition"])
    if "|" in cond_str:
        raise RuleValidationError(
            "Pipe aggregation syntax in condition ('| count() ...') is unsupported; use the explicit 'aggregation' block."
        )
    if " near " in f" {cond_str.lower()} ":
        raise RuleValidationError("Legacy 'near' condition operator is unsupported.")

    # Check selection field modifiers explicitly before pySigma parse
    for sel_name, sel_body in detection.items():
        if sel_name == "condition":
            continue
        _validate_selection_modifiers(sel_name, sel_body)

    # Validate via pySigma SigmaRule.from_yaml
    try:
        sigma_rule = SigmaRule.from_yaml(raw_yaml)
    except SigmaError as exc:
        raise RuleValidationError(f"pySigma validation failed: {exc}") from exc
    except Exception as exc:
        raise RuleValidationError(f"Invalid Sigma rule structure: {exc}") from exc

    # Validate optional ThreatHunt-X aggregation extension
    agg = raw_dict.get("aggregation")
    if agg is not None:
        if not isinstance(agg, dict):
            raise RuleValidationError("'aggregation' must be a mapping")
        agg_type = agg.get("type", "count")
        if agg_type not in {"count", "distinct_count", "sequence_failed_then_success"}:
            raise RuleValidationError(f"Unsupported aggregation type: {agg_type!r}")
        if int(agg.get("timeframe_seconds", 0)) <= 0:
            raise RuleValidationError("aggregation.timeframe_seconds must be > 0")

    return sigma_rule


def _validate_selection_modifiers(sel_name: str, sel_body: Any) -> None:
    items = sel_body if isinstance(sel_body, list) else [sel_body]
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in item:
            if "|" not in key:
                continue
            parts = key.split("|")[1:]
            for mod in parts:
                m = mod.strip().lower()
                if m in UNSUPPORTED_MODIFIERS or m not in SUPPORTED_MODIFIERS:
                    raise RuleValidationError(
                        f"Unsupported modifier '|{m}' in selection '{sel_name}'. "
                        f"Supported modifiers: {sorted(SUPPORTED_MODIFIERS)}"
                    )
