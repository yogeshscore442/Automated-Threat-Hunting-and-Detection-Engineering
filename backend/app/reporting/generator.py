"""Evidence-based SOC investigation report generator (Markdown, HTML, JSON)."""

from __future__ import annotations

import html
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.intelligence.mitre import enrich_technique
from app.models.detection import DetectionAlert
from app.models.investigation import InvestigationCase, ReportRecord
from app.models.telemetry import NormalizedEvent


def generate_investigation_report(
    db: Session,
    *,
    case: InvestigationCase,
    reports_dir: Path,
    report_format: str = "markdown",
) -> ReportRecord:
    """Compile a structured, evidence-backed SOC investigation report and persist to disk & DB."""
    reports_dir.mkdir(parents=True, exist_ok=True)

    linked_alerts = list(
        db.scalars(
            select(DetectionAlert)
            .where(DetectionAlert.case_id == case.id)
            .order_by(DetectionAlert.event_timestamp.asc())
        ).all()
    )
    event_uids = sorted({a.event_uid for a in linked_alerts} | {
        uid for a in linked_alerts for uid in (a.related_event_uids or [])
    })
    linked_events: list[NormalizedEvent] = []
    if event_uids:
        linked_events = list(
            db.scalars(
                select(NormalizedEvent)
                .where(NormalizedEvent.event_uid.in_(event_uids))
                .order_by(NormalizedEvent.timestamp.asc())
            ).all()
        )

    mitre_details = [enrich_technique(tid) for tid in (case.mitre_techniques or [])]
    timeline_sorted = sorted(case.timeline_entries, key=lambda t: t.event_time)

    # Extract observable IOCs from linked events
    iocs = {
        "hostnames": sorted({e.hostname for e in linked_events if e.hostname}),
        "usernames": sorted({e.username for e in linked_events if e.username}),
        "source_ips": sorted({e.source_ip for e in linked_events if e.source_ip}),
        "destination_ips": sorted({e.destination_ip for e in linked_events if e.destination_ip}),
        "dns_queries": sorted({e.dns_query for e in linked_events if e.dns_query}),
        "file_paths": sorted({e.file_path for e in linked_events if e.file_path}),
        "hashes": [e.file_hashes for e in linked_events if e.file_hashes],
        "data_origins": sorted({e.data_origin for e in linked_events}),
    }

    report_uid = f"RPT-{case.case_uid}-{uuid.uuid4().hex[:6].upper()}"
    generated_at = datetime.now(UTC)

    bundle: dict[str, Any] = {
        "report_uid": report_uid,
        "generated_at": generated_at.isoformat(),
        "case": {
            "case_uid": case.case_uid,
            "title": case.title,
            "description": case.description,
            "severity": case.severity,
            "status": case.status,
            "assignee": case.assignee,
            "hostname": case.hostname,
            "username": case.username,
            "risk_score": case.risk_score,
            "conclusion": case.conclusion,
            "recommendations": case.recommendations,
        },
        "mitre_attack": mitre_details,
        "alerts": [
            {
                "alert_uid": a.alert_uid,
                "rule_id": a.rule_id,
                "rule_title": a.rule_title,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
                "data_origin": a.data_origin,
                "event_timestamp": a.event_timestamp.isoformat(),
                "matched_fields": a.matched_fields,
                "risk_breakdown": a.risk_breakdown,
            }
            for a in linked_alerts
        ],
        "timeline": [
            {
                "event_time": t.event_time.isoformat(),
                "entry_type": t.entry_type,
                "title": t.title,
                "details": t.details,
                "mitre_technique": t.mitre_technique,
                "data_origin": t.data_origin,
                "event_uid": t.event_uid,
            }
            for t in timeline_sorted
        ],
        "observables_and_iocs": iocs,
        "analyst_notes": [
            {
                "author": n.author,
                "content": n.content,
                "created_at": n.created_at.isoformat(),
            }
            for n in case.notes
        ],
    }

    ext = {"markdown": "md", "html": "html", "json": "json"}[report_format]
    file_path = reports_dir / f"{report_uid}.{ext}"

    if report_format == "json":
        file_path.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")
    elif report_format == "markdown":
        file_path.write_text(_render_markdown(bundle), encoding="utf-8")
    else:
        file_path.write_text(_render_html(bundle), encoding="utf-8")

    rec = ReportRecord(
        report_uid=report_uid,
        case_id=case.id,
        title=f"Investigation Report: {case.title}",
        report_format=report_format,
        file_path=str(file_path),
        generated_at=generated_at,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _render_markdown(b: dict[str, Any]) -> str:
    c = b["case"]
    lines = [
        f"# ThreatHunt-X Investigation Report: {c['title']}",
        "",
        f"- **Report ID:** `{b['report_uid']}`",
        f"- **Case ID:** `{c['case_uid']}`",
        f"- **Generated (UTC):** `{b['generated_at']}`",
        f"- **Severity:** `{c['severity'].upper()}` | **Status:** `{c['status']}` | **Risk Score:** `{c['risk_score']}/100`",
        f"- **Primary Host:** `{c.get('hostname') or 'N/A'}` | **Primary User:** `{c.get('username') or 'N/A'}`",
        f"- **Telemetry Origins:** `{', '.join(b['observables_and_iocs'].get('data_origins') or ['N/A'])}`",
        "",
        "## 1. Executive Summary",
        c.get("description") or "No description provided.",
        "",
        "### Analyst Conclusion",
        c.get("conclusion") or "Investigation ongoing; review timeline and evidence below.",
        "",
        "## 2. Triggered Detections & Explainable Risk",
        "| Timestamp (UTC) | Alert ID | Rule Title | Severity | Risk Score | Origin |",
        "|---|---|---|---|---|---|",
    ]
    for a in b["alerts"]:
        lines.append(
            f"| {a['event_timestamp']} | `{a['alert_uid']}` | {a['rule_title']} | {a['severity']} | {a['risk_score']} | `{a['data_origin']}` |"
        )
    if not b["alerts"]:
        lines.append("| — | — | No alerts linked directly | — | — | — |")

    lines.extend(["", "## 3. MITRE ATT&CK Mapping"])
    for m in b["mitre_attack"]:
        lines.append(f"- **{m['technique_id']} ({m['name']})** — Tactic: `{m['tactic']}`")
    if not b["mitre_attack"]:
        lines.append("- None mapped.")

    lines.extend([
        "",
        "## 4. Chronological Incident Timeline",
        "| Time (UTC) | Type | Event / Action | Details | Origin |",
        "|---|---|---|---|---|",
    ])
    for t in b["timeline"]:
        details = str(t["details"]).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {t['event_time']} | `{t['entry_type']}` | {t['title']} | {details} | `{t['data_origin']}` |"
        )

    iocs = b["observables_and_iocs"]
    lines.extend([
        "",
        "## 5. Observed Indicators & Artifacts",
        f"- **Hostnames:** {', '.join(iocs['hostnames']) or 'None'}",
        f"- **Usernames:** {', '.join(iocs['usernames']) or 'None'}",
        f"- **Source IPs:** {', '.join(iocs['source_ips']) or 'None'}",
        f"- **Destination IPs:** {', '.join(iocs['destination_ips']) or 'None'}",
        f"- **DNS Queries:** {', '.join(iocs['dns_queries']) or 'None'}",
        f"- **File Paths:** {', '.join(iocs['file_paths']) or 'None'}",
        "",
        "## 6. Analyst Notes",
    ])
    for n in b["analyst_notes"]:
        lines.append(f"- **[{n['created_at']}] {n['author']}:** {n['content']}")
    if not b["analyst_notes"]:
        lines.append("- No analyst notes recorded.")

    lines.extend(["", "## 7. Recommendations"])
    for rec in c.get("recommendations") or []:
        lines.append(f"- {rec}")

    return "\n".join(lines) + "\n"


def _render_html(b: dict[str, Any]) -> str:
    c = b["case"]
    esc = html.escape
    alert_rows = "".join(
        f"<tr><td>{esc(a['event_timestamp'])}</td><td><code>{esc(a['alert_uid'])}</code></td>"
        f"<td>{esc(a['rule_title'])}</td><td>{esc(a['severity'])}</td>"
        f"<td>{a['risk_score']}</td><td>{esc(a['data_origin'])}</td></tr>"
        for a in b["alerts"]
    )
    timeline_rows = "".join(
        f"<tr><td>{esc(t['event_time'])}</td><td>{esc(t['entry_type'])}</td>"
        f"<td>{esc(t['title'])}</td><td>{esc(str(t['details']))}</td></tr>"
        for t in b["timeline"]
    )
    mitre_items = "".join(
        f"<li><strong>{esc(m['technique_id'])}</strong>: {esc(m['name'])} (<em>{esc(m['tactic'])}</em>)</li>"
        for m in b["mitre_attack"]
    )
    rec_items = "".join(f"<li>{esc(r)}</li>" for r in (c.get("recommendations") or []))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>{esc(b['report_uid'])} - {esc(c['title'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 960px; color: #0f172a; line-height: 1.5; }}
    h1, h2 {{ border-bottom: 1px solid #cbd5e1; padding-bottom: 0.3rem; }}
    .meta {{ background: #f8fafc; border: 1px solid #e2e8f0; padding: 1rem; border-radius: 6px; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.9rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem; text-align: left; }}
    th {{ background: #f1f5f9; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; }}
  </style>
</head>
<body>
  <h1>ThreatHunt-X Investigation Report: {esc(c['title'])}</h1>
  <div class="meta">
    <p><strong>Report UID:</strong> <code>{esc(b['report_uid'])}</code> | <strong>Case UID:</strong> <code>{esc(c['case_uid'])}</code></p>
    <p><strong>Severity:</strong> {esc(c['severity'].upper())} | <strong>Risk Score:</strong> {c['risk_score']}/100 | <strong>Status:</strong> {esc(c['status'])}</p>
    <p><strong>Host:</strong> {esc(str(c.get('hostname') or 'N/A'))} | <strong>User:</strong> {esc(str(c.get('username') or 'N/A'))}</p>
    <p><strong>Generated (UTC):</strong> {esc(b['generated_at'])}</p>
  </div>
  <h2>Executive Summary</h2>
  <p>{esc(c.get('description') or 'No description provided.')}</p>
  <p><strong>Conclusion:</strong> {esc(c.get('conclusion') or 'Pending analyst sign-off.')}</p>
  <h2>Detections</h2>
  <table><thead><tr><th>Time (UTC)</th><th>Alert UID</th><th>Rule</th><th>Severity</th><th>Risk</th><th>Origin</th></tr></thead>
  <tbody>{alert_rows or '<tr><td colspan="6">No linked alerts</td></tr>'}</tbody></table>
  <h2>MITRE ATT&amp;CK Techniques</h2>
  <ul>{mitre_items or '<li>None mapped</li>'}</ul>
  <h2>Chronological Timeline</h2>
  <table><thead><tr><th>Time (UTC)</th><th>Type</th><th>Title</th><th>Details</th></tr></thead>
  <tbody>{timeline_rows or '<tr><td colspan="4">No timeline entries</td></tr>'}</tbody></table>
  <h2>Recommendations</h2>
  <ul>{rec_items}</ul>
</body>
</html>
"""
