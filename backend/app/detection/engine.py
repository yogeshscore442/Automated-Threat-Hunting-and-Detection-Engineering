"""Sigma-style YAML detection engine supporting field mapping, modifiers, boolean AST, and temporal aggregation."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.logging_config import get_logger
from app.detection.sigma_compat import RuleValidationError, validate_sigma_yaml_dict
from app.detection.tuning import evaluate_tuning_rules
from app.intelligence.mitre import extract_mitre_from_tags
from app.models.detection import DetectionAlert, DetectionRuleRecord, RuleExecutionLog
from app.models.telemetry import NormalizedEvent
from app.scoring.engine import score_alert

logger = get_logger(__name__)

# Maps common Sigma field names to canonical NormalizedEvent attributes (or provider_fields fallback)
SIGMA_FIELD_MAP: dict[str, str] = {
    "eventid": "event_id",
    "event_id": "event_id",
    "source": "source",
    "channel": "channel",
    "computer": "hostname",
    "hostname": "hostname",
    "user": "username",
    "username": "username",
    "targetusername": "target_username",
    "image": "process_path",
    "newprocessname": "process_path",
    "processname": "process_name",
    "process_name": "process_name",
    "process_path": "process_path",
    "normalized_process_path": "normalized_process_path",
    "processid": "process_id",
    "processguid": "process_guid",
    "parentimage": "parent_process_path",
    "parentprocessname": "parent_process_path",
    "parent_process_name": "parent_process_name",
    "parent_process_path": "parent_process_path",
    "commandline": "command_line",
    "command_line": "command_line",
    "scriptblocktext": "command_line",
    "payload": "command_line",
    "sourceip": "source_ip",
    "ipaddress": "source_ip",
    "source_ip": "source_ip",
    "destinationip": "destination_ip",
    "destination_ip": "destination_ip",
    "destinationport": "destination_port",
    "destination_port": "destination_port",
    "targetfilename": "file_path",
    "imageloaded": "file_path",
    "file_path": "file_path",
    "normalized_file_path": "normalized_file_path",
    "targetobject": "registry_path",
    "registry_path": "registry_path",
    "queryname": "dns_query",
    "dns_query": "dns_query",
    "logontype": "logon_type",
    "logon_type": "logon_type",
    "servicename": "service_name",
    "service_name": "service_name",
    "taskname": "task_name",
    "task_name": "task_name",
}

LOGSOURCE_CATEGORY_EVENT_IDS: dict[str, set[int]] = {
    "process_creation": {1, 4688},
    "network_connection": {3},
    "file_event": {11, 23, 26},
    "registry_event": {12, 13, 14},
    "registry_set": {13},
    "registry_add": {12},
    "registry_delete": {12},
    "dns_query": {22},
    "process_access": {10},
    "ps_script": {4103, 4104},
    "ps_module": {4103},
    "process_tampering": {25},
    "image_load": {7},
    "create_remote_thread": {8},
}


@dataclass
class CompiledRule:
    rule_id: str
    title: str
    description: str
    author: str
    status: str
    version: str
    severity: str
    confidence: str
    file_path: str
    logsource: dict[str, Any]
    detections: dict[str, Any]
    condition: str
    aggregation: dict[str, Any] | None
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    false_positives: list[str]
    investigation_steps: list[str]
    required_telemetry: list[str]
    references: list[str]
    created_date: str | None
    modified_date: str | None
    raw_yaml: str
    is_valid: bool = True
    validation_error: str | None = None
    _cond_tokens: list[str] = field(default_factory=list)


def event_to_dict(evt: NormalizedEvent) -> dict[str, Any]:
    return {
        "event_uid": evt.event_uid,
        "timestamp": evt.timestamp,
        "event_id": evt.event_id,
        "source": evt.source,
        "channel": evt.channel,
        "hostname": evt.hostname,
        "username": evt.username,
        "target_username": evt.target_username,
        "process_name": evt.process_name,
        "process_path": evt.process_path,
        "normalized_process_path": evt.normalized_process_path,
        "process_id": evt.process_id,
        "process_guid": evt.process_guid,
        "parent_process_name": evt.parent_process_name,
        "parent_process_path": evt.parent_process_path,
        "command_line": evt.command_line,
        "source_ip": evt.source_ip,
        "destination_ip": evt.destination_ip,
        "destination_port": evt.destination_port,
        "file_path": evt.file_path,
        "normalized_file_path": evt.normalized_file_path,
        "file_hashes": evt.file_hashes or {},
        "registry_path": evt.registry_path,
        "dns_query": evt.dns_query,
        "logon_type": evt.logon_type,
        "service_name": evt.service_name,
        "task_name": evt.task_name,
        "data_origin": evt.data_origin,
        "provider_fields": evt.provider_fields or {},
        "raw_event": evt.raw_event or {},
    }


def _resolve_field_value(event_dict: dict[str, Any], sigma_field: str) -> Any:
    key_lower = sigma_field.lower()
    mapped = SIGMA_FIELD_MAP.get(key_lower)
    if mapped and event_dict.get(mapped) is not None:
        return event_dict[mapped]
    # Check provider_fields (exact or case-insensitive)
    pf = event_dict.get("provider_fields") or {}
    if sigma_field in pf:
        return pf[sigma_field]
    for k, v in pf.items():
        if k.lower() == key_lower:
            return v
    # Fallback to direct canonical key or raw_event
    if sigma_field in event_dict:
        return event_dict[sigma_field]
    raw = event_dict.get("raw_event") or {}
    if isinstance(raw, dict):
        if sigma_field in raw:
            return raw[sigma_field]
        evt_data = raw.get("EventData")
        if isinstance(evt_data, dict) and sigma_field in evt_data:
            return evt_data[sigma_field]
    return None


def _matches_single_value(actual: Any, pattern: Any, modifiers: list[str]) -> bool:
    if pattern is None:
        return actual is None
    if actual is None:
        return False

    mods = {m.lower() for m in modifiers}
    cased = "cased" in mods

    if "cidr" in mods:
        try:
            ip_obj = ipaddress.ip_address(str(actual).strip())
            net_obj = ipaddress.ip_network(str(pattern).strip(), strict=False)
            return ip_obj in net_obj
        except ValueError:
            return False

    actual_str = str(actual)
    pat_str = str(pattern)

    if "windash" in mods:
        # Match Windows CLI flags with either - or /
        variants = [pat_str]
        if pat_str.startswith("-"):
            variants.append("/" + pat_str[1:])
        elif pat_str.startswith("/"):
            variants.append("-" + pat_str[1:])
        sub_mods = [m for m in modifiers if m.lower() != "windash"]
        return any(_matches_single_value(actual, var, sub_mods) for var in variants)

    if "base64" in mods:
        b64_utf8 = base64.b64encode(pat_str.encode("utf-8")).decode("ascii")
        b64_utf16 = base64.b64encode(pat_str.encode("utf-16le")).decode("ascii")
        return (b64_utf8 in actual_str) or (b64_utf16 in actual_str)

    if "re" in mods:
        flags = 0 if cased else re.IGNORECASE
        return re.search(pat_str, actual_str, flags=flags) is not None

    # Special case: matching ProcessName/ParentProcessName against full paths if user passed full path in Image
    cmp_actual = actual_str if cased else actual_str.lower()
    cmp_pat = pat_str if cased else pat_str.lower()

    if "contains" in mods:
        return cmp_pat in cmp_actual
    if "startswith" in mods:
        return cmp_actual.startswith(cmp_pat)
    if "endswith" in mods:
        return cmp_actual.endswith(cmp_pat)

    # Wildcard glob matching (* or ?)
    if "*" in cmp_pat or "?" in cmp_pat:
        return fnmatch.fnmatchcase(cmp_actual, cmp_pat)

    # Exact numeric/string match
    if isinstance(actual, int) and isinstance(pattern, int):
        return actual == pattern
    return cmp_actual == cmp_pat


def _eval_field_spec(event_dict: dict[str, Any], field_expr: str, expected: Any) -> bool:
    parts = field_expr.split("|")
    field_name = parts[0].strip()
    modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]
    actual = _resolve_field_value(event_dict, field_name)

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_matches_single_value(actual, val, modifiers) for val in expected)
        return any(_matches_single_value(actual, val, modifiers) for val in expected)
    return _matches_single_value(actual, expected, modifiers)


def _eval_selection(event_dict: dict[str, Any], selection_body: Any) -> bool:
    if isinstance(selection_body, dict):
        return all(_eval_field_spec(event_dict, k, v) for k, v in selection_body.items())
    if isinstance(selection_body, list):
        # List of dicts (OR of ANDs) or list of keyword strings
        for item in selection_body:
            if isinstance(item, dict):
                if all(_eval_field_spec(event_dict, k, v) for k, v in item.items()):
                    return True
            else:
                # Keyword match across command_line / raw_event
                haystack = f"{event_dict.get('command_line') or ''} {event_dict.get('raw_event') or ''}".lower()
                if str(item).lower() in haystack:
                    return True
        return False
    return False


_TOKEN_RE = re.compile(
    r"\(|\)|1\s+of\s+them|all\s+of\s+them|1\s+of\s+[A-Za-z0-9_*]+|all\s+of\s+[A-Za-z0-9_*]+|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_]+",
    re.IGNORECASE,
)


def _eval_condition(condition: str, selection_results: dict[str, bool]) -> bool:
    """Recursive descent parser for Sigma boolean conditions."""
    tokens = _TOKEN_RE.findall(condition)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (p := peek()) and p.lower() == "or":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (p := peek()) and p.lower() == "and":
            consume()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        p = peek()
        if p and p.lower() == "not":
            consume()
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        tok = peek()
        if tok is None:
            raise RuleValidationError(f"Unexpected end of condition: {condition}")
        if tok == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise RuleValidationError(f"Missing closing ')' in condition: {condition}")
            consume()
            return val
        consume()
        low = tok.lower().strip()
        if low == "1 of them":
            return any(selection_results.values())
        if low == "all of them":
            return bool(selection_results) and all(selection_results.values())
        if low.startswith("1 of "):
            pat = low[5:].strip()
            matched = [v for k, v in selection_results.items() if fnmatch.fnmatchcase(k.lower(), pat)]
            return any(matched)
        if low.startswith("all of "):
            pat = low[7:].strip()
            matched = [v for k, v in selection_results.items() if fnmatch.fnmatchcase(k.lower(), pat)]
            return bool(matched) and all(matched)
        if tok in selection_results:
            return selection_results[tok]
        for k, v in selection_results.items():
            if k.lower() == low:
                return v
        raise RuleValidationError(f"Unknown selection identifier '{tok}' in condition '{condition}'")

    result = parse_or()
    if pos != len(tokens):
        raise RuleValidationError(f"Unexpected trailing token '{tokens[pos]}' in condition '{condition}'")
    return result


def matches_logsource(event_dict: dict[str, Any], logsource: dict[str, Any]) -> bool:
    service = str(logsource.get("service") or "").lower()
    category = str(logsource.get("category") or "").lower()

    if service:
        src = str(event_dict.get("source") or "").lower()
        chn = str(event_dict.get("channel") or "").lower()
        if service == "security" and src != "security" and "security" not in chn:
            return False
        if service == "sysmon" and src != "sysmon" and "sysmon" not in chn:
            return False
        if service == "powershell" and src != "powershell" and "powershell" not in chn:
            return False

    if category:
        allowed_eids = LOGSOURCE_CATEGORY_EVENT_IDS.get(category)
        if allowed_eids and int(event_dict.get("event_id") or -1) not in allowed_eids:
            return False

    return True


def evaluate_rule_on_event(rule: CompiledRule, event_dict: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Evaluate a single CompiledRule against a single normalized event dict."""
    if not matches_logsource(event_dict, rule.logsource):
        return False, {}

    selection_results: dict[str, bool] = {}
    matched_selections: list[str] = []
    for sel_name, sel_body in rule.detections.items():
        if sel_name == "condition":
            continue
        hit = _eval_selection(event_dict, sel_body)
        selection_results[sel_name] = hit
        if hit:
            matched_selections.append(sel_name)

    matched = _eval_condition(rule.condition, selection_results)
    if not matched:
        return False, {}

    evidence = {
        "matched_selections": matched_selections,
        "event_id": event_dict.get("event_id"),
        "process_name": event_dict.get("process_name"),
        "command_line": event_dict.get("command_line"),
        "source_ip": event_dict.get("source_ip"),
        "destination_ip": event_dict.get("destination_ip"),
        "file_path": event_dict.get("file_path"),
        "registry_path": event_dict.get("registry_path"),
        "dns_query": event_dict.get("dns_query"),
    }
    return True, {k: v for k, v in evidence.items() if v is not None}


class DetectionEngine:
    """Loads, validates, persists, and executes Sigma-style detection rules."""

    def __init__(self, rules_dir: Path) -> None:
        self.rules_dir = rules_dir
        self.rules: dict[str, CompiledRule] = {}

    def load_rules(self, db: Session | None = None) -> list[CompiledRule]:
        """Load and validate all YAML detection rules from rules/sigma and rules/custom."""
        loaded: list[CompiledRule] = []
        search_dirs = [self.rules_dir / "sigma", self.rules_dir / "custom"]

        for directory in search_dirs:
            if not directory.exists():
                continue
            for yaml_file in sorted(directory.rglob("*.y*ml")):
                # Skip hunting hypothesis catalog file if stored under rules/custom
                if "hunting" in yaml_file.name.lower():
                    continue
                raw_text = yaml_file.read_text(encoding="utf-8")
                compiled = self._compile_rule_file(yaml_file, raw_text)
                self.rules[compiled.rule_id] = compiled
                loaded.append(compiled)

        if db is not None:
            self._sync_rules_to_db(db, loaded)

        return loaded

    def _compile_rule_file(self, yaml_file: Path, raw_text: str) -> CompiledRule:
        try:
            data = yaml.safe_load(raw_text) or {}
            sigma_rule = validate_sigma_yaml_dict(data, raw_text)
        except Exception as exc:
            data = {}
            try:
                data = yaml.safe_load(raw_text) or {}
            except Exception as yaml_exc:
                logger.debug("Fallback YAML parse failed", extra={"extra_fields": {"file": str(yaml_file), "error": str(yaml_exc)}})
            rid = str(data.get("name") or data.get("id") or yaml_file.stem)
            return CompiledRule(
                rule_id=rid,
                title=str(data.get("title") or yaml_file.stem),
                description=str(data.get("description") or "Validation failed"),
                author=str(data.get("author") or "Unknown"),
                status="invalid",
                version=str(data.get("rule_version") or data.get("version") or "1.0.0"),
                severity=str(data.get("level") or "medium"),
                confidence="indicator",
                file_path=str(yaml_file),
                logsource=data.get("logsource") or {},
                detections={},
                condition="",
                aggregation=None,
                mitre_techniques=[],
                mitre_tactics=[],
                false_positives=list(data.get("falsepositives") or []),
                investigation_steps=list(data.get("investigation_steps") or []),
                required_telemetry=list(data.get("required_telemetry") or []),
                references=list(data.get("references") or []),
                created_date=str(data.get("date")) if data.get("date") else None,
                modified_date=str(data.get("modified")) if data.get("modified") else None,
                raw_yaml=raw_text,
                is_valid=False,
                validation_error=str(exc),
            )

        techniques, tactics = extract_mitre_from_tags(data.get("tags"))
        # Also test condition parser at load time with dummy False dict to catch syntax typos early
        det_block = data.get("detection") or {}
        dummy_sels = {k: False for k in det_block if k != "condition"}
        validation_error = None
        is_valid = True
        try:
            _eval_condition(str(det_block["condition"]), dummy_sels)
        except RuleValidationError as exc:
            is_valid = False
            validation_error = str(exc)

        return CompiledRule(
            rule_id=str(sigma_rule.name or sigma_rule.id or data.get("id")),
            title=sigma_rule.title,
            description=str(data.get("description") or sigma_rule.description or ""),
            author=str(data.get("author") or sigma_rule.author or "ThreatHunt-X"),
            status=str(data.get("status") or "stable"),
            version=str(data.get("rule_version") or data.get("version") or "1.0.0"),
            severity=str(data.get("level") or "medium").lower(),
            confidence=str(data.get("confidence") or "suspicious"),
            file_path=str(yaml_file),
            logsource=dict(data.get("logsource") or {}),
            detections=dict(det_block),
            condition=str(det_block["condition"]),
            aggregation=data.get("aggregation"),
            mitre_techniques=techniques,
            mitre_tactics=tactics,
            false_positives=list(data.get("falsepositives") or []),
            investigation_steps=list(data.get("investigation_steps") or []),
            required_telemetry=list(data.get("required_telemetry") or []),
            references=list(data.get("references") or []),
            created_date=str(data.get("date")) if data.get("date") else None,
            modified_date=str(data.get("modified")) if data.get("modified") else None,
            raw_yaml=raw_text,
            is_valid=is_valid,
            validation_error=validation_error,
        )

    def _sync_rules_to_db(self, db: Session, compiled_rules: list[CompiledRule]) -> None:
        for rule in compiled_rules:
            existing = db.scalar(
                select(DetectionRuleRecord).where(DetectionRuleRecord.rule_id == rule.rule_id)
            )
            if existing:
                existing.title = rule.title
                existing.description = rule.description
                existing.author = rule.author
                existing.status = rule.status
                existing.version = rule.version
                existing.severity = rule.severity
                existing.file_path = rule.file_path
                existing.logsource = rule.logsource
                existing.mitre_techniques = rule.mitre_techniques
                existing.mitre_tactics = rule.mitre_tactics
                existing.false_positives = rule.false_positives
                existing.investigation_steps = rule.investigation_steps
                existing.required_telemetry = rule.required_telemetry
                existing.references = rule.references
                existing.is_valid = rule.is_valid
                existing.validation_error = rule.validation_error
                existing.created_date = rule.created_date
                existing.modified_date = rule.modified_date
                existing.raw_yaml = rule.raw_yaml
            else:
                db.add(
                    DetectionRuleRecord(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        description=rule.description,
                        author=rule.author,
                        status=rule.status,
                        version=rule.version,
                        severity=rule.severity,
                        enabled=rule.is_valid,
                        file_path=rule.file_path,
                        logsource=rule.logsource,
                        mitre_techniques=rule.mitre_techniques,
                        mitre_tactics=rule.mitre_tactics,
                        false_positives=rule.false_positives,
                        investigation_steps=rule.investigation_steps,
                        required_telemetry=rule.required_telemetry,
                        references=rule.references,
                        is_valid=rule.is_valid,
                        validation_error=rule.validation_error,
                        created_date=rule.created_date,
                        modified_date=rule.modified_date,
                        raw_yaml=rule.raw_yaml,
                    )
                )
        db.commit()

    def evaluate_events(
        self,
        db: Session,
        events: list[NormalizedEvent],
        *,
        trigger_source: str = "manual",
    ) -> dict[str, Any]:
        """Run all enabled valid rules against provided events (plus lookback window for temporal rules)."""
        start_t = time.perf_counter()
        if not self.rules:
            self.load_rules(db)

        db_rules = {
            r.rule_id: r
            for r in db.scalars(select(DetectionRuleRecord)).all()
        }
        active_rules = [
            rule
            for rid, rule in self.rules.items()
            if rule.is_valid and (rid not in db_rules or db_rules[rid].enabled)
        ]

        event_dicts = [(evt, event_to_dict(evt)) for evt in events]
        created_alerts: list[DetectionAlert] = []
        suppressed_count = 0
        now_utc = datetime.now(UTC)

        # 1. Single-event rules
        single_rules = [r for r in active_rules if not r.aggregation]
        for rule in single_rules:
            rule_rec = db_rules.get(rule.rule_id)
            if rule_rec:
                rule_rec.last_executed_at = now_utc

            for orm_evt, evt_dict in event_dicts:
                matched, evidence = evaluate_rule_on_event(rule, evt_dict)
                if not matched:
                    continue

                alert_uid = hashlib.sha256(
                    f"{rule.rule_id}|{orm_evt.event_uid}".encode()
                ).hexdigest()[:28]

                if db.scalar(select(DetectionAlert.id).where(DetectionAlert.alert_uid == alert_uid)):
                    continue

                suppressed, sup_reason = evaluate_tuning_rules(
                    db, rule_id=rule.rule_id, event_fields=evt_dict
                )
                risk = score_alert(
                    severity=rule.severity,
                    mitre_tactics=rule.mitre_tactics,
                    username=orm_evt.username,
                    confidence=rule.confidence,
                    related_event_count=1,
                    suppressed=suppressed,
                )
                if suppressed:
                    suppressed_count += 1

                # Enrich event's MITRE techniques list
                if rule.mitre_techniques:
                    merged = sorted(set((orm_evt.mitre_techniques or []) + rule.mitre_techniques))
                    orm_evt.mitre_techniques = merged

                alert = DetectionAlert(
                    alert_uid=alert_uid,
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    status="benign_admin" if suppressed else "open",
                    event_uid=orm_evt.event_uid,
                    related_event_uids=[orm_evt.event_uid],
                    hostname=orm_evt.hostname,
                    username=orm_evt.username,
                    data_origin=orm_evt.data_origin,
                    mitre_techniques=rule.mitre_techniques,
                    mitre_tactics=rule.mitre_tactics,
                    risk_score=risk.score,
                    risk_breakdown=risk.breakdown,
                    matched_fields=evidence,
                    summary=f"[{rule.severity.upper()}] {rule.title} on {orm_evt.hostname} (user={orm_evt.username or 'N/A'})",
                    suppressed=suppressed,
                    suppression_reason=sup_reason,
                    event_timestamp=orm_evt.timestamp,
                )
                db.add(alert)
                created_alerts.append(alert)
                if rule_rec:
                    rule_rec.hit_count += 1

        # 2. Temporal / Aggregation rules
        agg_rules = [r for r in active_rules if r.aggregation]
        if agg_rules and events:
            min_ts = min(e.timestamp for e in events)
            max_ts = max(e.timestamp for e in events)
            max_lookback = max(int(r.aggregation.get("timeframe_seconds", 300)) for r in agg_rules if r.aggregation)
            window_start = min_ts - timedelta(seconds=max_lookback)
            hist_events = db.scalars(
                select(NormalizedEvent)
                .where(NormalizedEvent.timestamp >= window_start, NormalizedEvent.timestamp <= max_ts)
                .order_by(NormalizedEvent.timestamp.asc())
            ).all()
            hist_dicts = [(e, event_to_dict(e)) for e in hist_events]

            for rule in agg_rules:
                rule_rec = db_rules.get(rule.rule_id)
                if rule_rec:
                    rule_rec.last_executed_at = now_utc
                new_agg_alerts = self._evaluate_aggregation_rule(db, rule, hist_dicts, rule_rec)
                for a in new_agg_alerts:
                    created_alerts.append(a)
                    if a.suppressed:
                        suppressed_count += 1

        duration_ms = round((time.perf_counter() - start_t) * 1000.0, 2)
        db.add(
            RuleExecutionLog(
                events_evaluated=len(events),
                rules_evaluated=len(active_rules),
                alerts_generated=len(created_alerts),
                alerts_suppressed=suppressed_count,
                duration_ms=duration_ms,
                trigger_source=trigger_source,
            )
        )
        db.commit()
        for a in created_alerts:
            db.refresh(a)

        return {
            "events_evaluated": len(events),
            "rules_evaluated": len(active_rules),
            "alerts_generated": len(created_alerts),
            "alerts_suppressed": suppressed_count,
            "duration_ms": duration_ms,
            "alerts": created_alerts,
        }

    def _evaluate_aggregation_rule(
        self,
        db: Session,
        rule: CompiledRule,
        hist_dicts: list[tuple[NormalizedEvent, dict[str, Any]]],
        rule_rec: DetectionRuleRecord | None,
    ) -> list[DetectionAlert]:
        agg = rule.aggregation or {}
        agg_type = agg.get("type", "count")
        timeframe = int(agg.get("timeframe_seconds", 300))
        min_count = int(agg.get("min_count", 5))
        group_fields: list[str] = list(agg.get("group_by") or ["hostname"])
        distinct_field: str | None = agg.get("distinct_field")

        generated: list[DetectionAlert] = []

        if agg_type in {"count", "distinct_count"}:
            # Match base condition first
            matching: list[tuple[NormalizedEvent, dict[str, Any]]] = []
            for orm_e, ed in hist_dicts:
                hit, _ = evaluate_rule_on_event(rule, ed)
                if hit:
                    matching.append((orm_e, ed))

            groups: dict[tuple[str, ...], list[tuple[NormalizedEvent, dict[str, Any]]]] = {}
            for orm_e, ed in matching:
                key = tuple(str(_resolve_field_value(ed, gf) or "unknown") for gf in group_fields)
                groups.setdefault(key, []).append((orm_e, ed))

            for gkey, items in groups.items():
                # Sliding window check anchored at each item
                items.sort(key=lambda pair: pair[0].timestamp)
                for idx, (anchor_evt, anchor_dict) in enumerate(items):
                    win_end = anchor_evt.timestamp
                    win_start = win_end - timedelta(seconds=timeframe)
                    in_win = [p for p in items[: idx + 1] if p[0].timestamp >= win_start]
                    if agg_type == "distinct_count" and distinct_field:
                        distinct_vals = {
                            str(_resolve_field_value(d, distinct_field))
                            for _, d in in_win
                            if _resolve_field_value(d, distinct_field)
                        }
                        metric_val = len(distinct_vals)
                    else:
                        metric_val = len(in_win)

                    if metric_val >= min_count:
                        alert = self._build_agg_alert(
                            db,
                            rule=rule,
                            gkey="|".join(gkey),
                            anchor_evt=anchor_evt,
                            anchor_dict=anchor_dict,
                            related_events=[p[0] for p in in_win],
                            extra_evidence={"count": metric_val, "timeframe_seconds": timeframe, "group_key": gkey},
                            rule_rec=rule_rec,
                        )
                        if alert:
                            generated.append(alert)
                        break

        elif agg_type == "sequence_failed_then_success":
            # Detect >= min_count failed logons (4625) followed by successful logon (4624) for same group
            fail_sel = agg.get("failure_selection", "selection_failed")
            succ_sel = agg.get("success_selection", "selection_success")
            groups_seq: dict[tuple[str, ...], list[tuple[NormalizedEvent, dict[str, Any], str]]] = {}

            for orm_e, ed in hist_dicts:
                if not matches_logsource(ed, rule.logsource):
                    continue
                if fail_sel in rule.detections and _eval_selection(ed, rule.detections[fail_sel]):
                    key = tuple(str(_resolve_field_value(ed, gf) or "unknown") for gf in group_fields)
                    groups_seq.setdefault(key, []).append((orm_e, ed, "fail"))
                elif succ_sel in rule.detections and _eval_selection(ed, rule.detections[succ_sel]):
                    key = tuple(str(_resolve_field_value(ed, gf) or "unknown") for gf in group_fields)
                    groups_seq.setdefault(key, []).append((orm_e, ed, "success"))

            for gkey, seq_items in groups_seq.items():
                seq_items.sort(key=lambda x: x[0].timestamp)
                for idx, (succ_evt, succ_dict, kind) in enumerate(seq_items):
                    if kind != "success":
                        continue
                    win_start = succ_evt.timestamp - timedelta(seconds=timeframe)
                    prior_fails = [
                        p
                        for p in seq_items[:idx]
                        if p[2] == "fail" and p[0].timestamp >= win_start
                    ]
                    if len(prior_fails) >= min_count:
                        related = [p[0] for p in prior_fails] + [succ_evt]
                        alert = self._build_agg_alert(
                            db,
                            rule=rule,
                            gkey="|".join(gkey),
                            anchor_evt=succ_evt,
                            anchor_dict=succ_dict,
                            related_events=related,
                            extra_evidence={
                                "prior_failures": len(prior_fails),
                                "success_event_uid": succ_evt.event_uid,
                                "timeframe_seconds": timeframe,
                            },
                            rule_rec=rule_rec,
                        )
                        if alert:
                            generated.append(alert)
                        break

        return generated

    def _build_agg_alert(
        self,
        db: Session,
        *,
        rule: CompiledRule,
        gkey: str,
        anchor_evt: NormalizedEvent,
        anchor_dict: dict[str, Any],
        related_events: list[NormalizedEvent],
        extra_evidence: dict[str, Any],
        rule_rec: DetectionRuleRecord | None,
    ) -> DetectionAlert | None:
        alert_uid = hashlib.sha256(
            f"{rule.rule_id}|{gkey}|{anchor_evt.event_uid}".encode()
        ).hexdigest()[:28]

        if db.scalar(select(DetectionAlert.id).where(DetectionAlert.alert_uid == alert_uid)):
            return None

        suppressed, sup_reason = evaluate_tuning_rules(
            db, rule_id=rule.rule_id, event_fields=anchor_dict
        )
        risk = score_alert(
            severity=rule.severity,
            mitre_tactics=rule.mitre_tactics,
            username=anchor_evt.username,
            confidence=rule.confidence,
            related_event_count=len(related_events),
            suppressed=suppressed,
        )
        if rule.mitre_techniques:
            for e in related_events:
                e.mitre_techniques = sorted(set((e.mitre_techniques or []) + rule.mitre_techniques))

        alert = DetectionAlert(
            alert_uid=alert_uid,
            rule_id=rule.rule_id,
            rule_title=rule.title,
            severity=rule.severity,
            confidence=rule.confidence,
            status="benign_admin" if suppressed else "open",
            event_uid=anchor_evt.event_uid,
            related_event_uids=[e.event_uid for e in related_events],
            hostname=anchor_evt.hostname,
            username=anchor_evt.username,
            data_origin=anchor_evt.data_origin,
            mitre_techniques=rule.mitre_techniques,
            mitre_tactics=rule.mitre_tactics,
            risk_score=risk.score,
            risk_breakdown=risk.breakdown,
            matched_fields=extra_evidence,
            summary=f"[{rule.severity.upper()}] {rule.title} ({len(related_events)} correlated events) on {anchor_evt.hostname}",
            suppressed=suppressed,
            suppression_reason=sup_reason,
            event_timestamp=anchor_evt.timestamp,
        )
        db.add(alert)
        if rule_rec:
            rule_rec.hit_count += 1
        return alert
