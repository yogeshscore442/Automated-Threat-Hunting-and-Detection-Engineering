"""Multi-stage alert correlation engine grouping related alerts into attack chains."""

from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.detection import DetectionAlert
from app.models.investigation import CorrelationIncident
from app.scoring.engine import score_correlation_incident


class CorrelationEngine:
    """Correlates active DetectionAlerts into multi-stage CorrelationIncident chains."""

    def __init__(self, correlation_dir: Path) -> None:
        self.correlation_dir = correlation_dir

    def load_correlation_rules(self) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        if not self.correlation_dir.exists():
            return rules
        for path in sorted(self.correlation_dir.glob("*.y*ml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            rules.extend(data.get("correlation_rules") or [])
        return rules

    def correlate_alerts(self, db: Session) -> list[CorrelationIncident]:
        """Evaluate defined correlation chains and generic multi-tactic host clusters."""
        active_alerts = list(
            db.scalars(
                select(DetectionAlert)
                .where(DetectionAlert.suppressed.is_(False))
                .order_by(DetectionAlert.event_timestamp.asc())
            ).all()
        )
        if len(active_alerts) < 2:
            return []

        created_incidents: list[CorrelationIncident] = []
        corr_rules = self.load_correlation_rules()

        # Group alerts by hostname
        by_host: dict[str, list[DetectionAlert]] = {}
        for alert in active_alerts:
            by_host.setdefault(alert.hostname, []).append(alert)

        for hostname, host_alerts in by_host.items():
            # 1. Explicit defined two-stage correlation rules
            for crule in corr_rules:
                tf = int(crule.get("timeframe_seconds", 1800))
                stage_a_ids = set(crule.get("stage_a_rules") or [])
                stage_b_ids = set(crule.get("stage_b_rules") or [])
                stage_a = [a for a in host_alerts if a.rule_id in stage_a_ids]
                stage_b = [a for a in host_alerts if a.rule_id in stage_b_ids]

                if not stage_a or not stage_b:
                    continue

                # Check if any stage_b occurs within timeframe after (or near) stage_a
                matched_alerts: list[DetectionAlert] = []
                for a_item in stage_a:
                    for b_item in stage_b:
                        delta = (b_item.event_timestamp - a_item.event_timestamp).total_seconds()
                        if -60 <= delta <= tf:
                            if a_item not in matched_alerts:
                                matched_alerts.append(a_item)
                            if b_item not in matched_alerts:
                                matched_alerts.append(b_item)

                if len(matched_alerts) >= 2:
                    inc = self._create_incident_if_new(
                        db,
                        rule_key=crule.get("correlation_id", "corr"),
                        rule_name=crule.get("name", "Multi-Stage Correlation"),
                        description=crule.get("description", ""),
                        hostname=hostname,
                        alerts=matched_alerts,
                        severity=str(crule.get("severity", "high")),
                    )
                    if inc:
                        created_incidents.append(inc)

            # 2. Generic multi-tactic host correlation if 3+ distinct tactics observed within 30 mins
            if len(host_alerts) >= 3:
                for idx, anchor in enumerate(host_alerts):
                    win_end = anchor.event_timestamp + timedelta(seconds=1800)
                    window_alerts = [
                        a
                        for a in host_alerts[idx:]
                        if a.event_timestamp <= win_end
                    ]
                    distinct_tactics = {t for a in window_alerts for t in (a.mitre_tactics or [])}
                    distinct_rules = {a.rule_id for a in window_alerts}
                    if len(distinct_tactics) >= 3 and len(distinct_rules) >= 3:
                        inc = self._create_incident_if_new(
                            db,
                            rule_key="corr-generic-multitactic",
                            rule_name="Multi-Tactic Endpoint Activity Cluster",
                            description=(
                                f"Detected {len(distinct_rules)} distinct detection rules spanning "
                                f"{len(distinct_tactics)} MITRE ATT&CK tactics on {hostname} within 30 minutes."
                            ),
                            hostname=hostname,
                            alerts=window_alerts,
                            severity="critical" if len(distinct_tactics) >= 4 else "high",
                        )
                        if inc:
                            created_incidents.append(inc)
                        break

        db.commit()
        for inc in created_incidents:
            db.refresh(inc)
        return created_incidents

    def _create_incident_if_new(
        self,
        db: Session,
        *,
        rule_key: str,
        rule_name: str,
        description: str,
        hostname: str,
        alerts: list[DetectionAlert],
        severity: str,
    ) -> CorrelationIncident | None:
        alerts_sorted = sorted(alerts, key=lambda a: a.event_timestamp)
        alert_uids = [a.alert_uid for a in alerts_sorted]
        corr_uid = hashlib.sha256(
            f"{rule_key}|{hostname}|{'|'.join(sorted(alert_uids))}".encode()
        ).hexdigest()[:24]

        existing = db.scalar(
            select(CorrelationIncident).where(CorrelationIncident.correlation_uid == corr_uid)
        )
        if existing:
            return None

        tactics = sorted({t for a in alerts_sorted for t in (a.mitre_tactics or [])})
        techniques = sorted({t for a in alerts_sorted for t in (a.mitre_techniques or [])})
        distinct_rules = len({a.rule_id for a in alerts_sorted})
        risk = score_correlation_incident(
            alert_scores=[a.risk_score for a in alerts_sorted],
            distinct_tactics=tactics,
            distinct_rules_count=distinct_rules,
        )

        usernames = [a.username for a in alerts_sorted if a.username]
        primary_user = usernames[0] if usernames else None
        origins = sorted({a.data_origin for a in alerts_sorted})
        data_origin = origins[0] if len(origins) == 1 else "mixed"

        incident = CorrelationIncident(
            correlation_uid=corr_uid,
            rule_name=rule_name,
            title=f"{rule_name} on {hostname}",
            description=description,
            hostname=hostname,
            username=primary_user,
            severity=severity,
            risk_score=risk.score,
            risk_breakdown=risk.breakdown,
            alert_uids=alert_uids,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            data_origin=data_origin,
            first_seen=alerts_sorted[0].event_timestamp,
            last_seen=alerts_sorted[-1].event_timestamp,
        )
        db.add(incident)
        for a in alerts_sorted:
            if not a.correlation_id:
                a.correlation_id = corr_uid
        return incident
