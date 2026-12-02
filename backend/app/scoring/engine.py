"""Explainable risk scoring engine for alerts and correlated incidents."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_BASE_WEIGHT: dict[str, float] = {
    "informational": 10.0,
    "low": 25.0,
    "medium": 50.0,
    "high": 75.0,
    "critical": 90.0,
}

TACTIC_IMPACT_BONUS: dict[str, float] = {
    "credential-access": 12.0,
    "defense-evasion": 10.0,
    "privilege-escalation": 12.0,
    "persistence": 9.0,
    "execution": 7.0,
    "command-and-control": 10.0,
    "initial-access": 8.0,
    "lateral-movement": 12.0,
    "impact": 14.0,
}

PRIVILEGED_ACCOUNTS = {"administrator", "system", "local service", "network service", "root"}


@dataclass
class RiskResult:
    score: float
    breakdown: dict[str, Any]


def score_alert(
    *,
    severity: str,
    mitre_tactics: list[str],
    username: str | None,
    confidence: str = "suspicious",
    related_event_count: int = 1,
    suppressed: bool = False,
) -> RiskResult:
    """Compute a transparent, deterministic 0-100 risk score with itemized explanations."""
    sev_key = severity.lower()
    base = SEVERITY_BASE_WEIGHT.get(sev_key, 40.0)

    tactic_bonus = 0.0
    highest_tactic = None
    for tac in mitre_tactics:
        b = TACTIC_IMPACT_BONUS.get(tac, 0.0)
        if b > tactic_bonus:
            tactic_bonus = b
            highest_tactic = tac

    priv_bonus = 6.0 if username and username.lower() in PRIVILEGED_ACCOUNTS else 0.0
    freq_bonus = min(10.0, max(0, related_event_count - 1) * 2.0)

    confidence_adj = 0.0
    if confidence == "indicator":
        confidence_adj = -5.0
    elif confidence == "high_confidence":
        confidence_adj = 5.0

    suppression_penalty = -80.0 if suppressed else 0.0

    raw_total = base + tactic_bonus + priv_bonus + freq_bonus + confidence_adj + suppression_penalty
    final_score = round(max(0.0, min(100.0, raw_total)), 1)

    factors = [
        {"factor": "Rule Severity Base", "value": base, "detail": f"Severity '{sev_key}' base weight"},
    ]
    if tactic_bonus > 0:
        factors.append(
            {
                "factor": "MITRE Tactic Criticality",
                "value": tactic_bonus,
                "detail": f"Highest tactic '{highest_tactic}' impact bonus",
            }
        )
    if priv_bonus > 0:
        factors.append(
            {
                "factor": "Privileged Account Context",
                "value": priv_bonus,
                "detail": f"Account '{username}' is high-privilege",
            }
        )
    if freq_bonus > 0:
        factors.append(
            {
                "factor": "Event Volume / Repetition",
                "value": freq_bonus,
                "detail": f"{related_event_count} related events in match window",
            }
        )
    if confidence_adj != 0:
        factors.append(
            {
                "factor": "Detection Confidence Modifier",
                "value": confidence_adj,
                "detail": f"Confidence tier '{confidence}'",
            }
        )
    if suppression_penalty != 0:
        factors.append(
            {
                "factor": "Tuning Suppression Applied",
                "value": suppression_penalty,
                "detail": "Matched verified benign allowlist rule",
            }
        )

    return RiskResult(
        score=final_score,
        breakdown={
            "final_score": final_score,
            "factors": factors,
            "formula": "clamp(0, 100, base + tactic_bonus + privilege_bonus + volume_bonus + confidence_adj + tuning_adj)",
        },
    )


def score_correlation_incident(
    *,
    alert_scores: list[float],
    distinct_tactics: list[str],
    distinct_rules_count: int,
) -> RiskResult:
    """Score a multi-stage correlated incident based on constituent alerts and kill-chain breadth."""
    max_alert = max(alert_scores) if alert_scores else 40.0
    chain_breadth_bonus = min(15.0, max(0, distinct_rules_count - 1) * 5.0)
    tactic_diversity_bonus = min(12.0, max(0, len(distinct_tactics) - 1) * 4.0)

    final_score = round(min(100.0, max_alert + chain_breadth_bonus + tactic_diversity_bonus), 1)
    return RiskResult(
        score=final_score,
        breakdown={
            "final_score": final_score,
            "factors": [
                {"factor": "Highest Constituent Alert", "value": max_alert, "detail": "Peak alert score in chain"},
                {
                    "factor": "Multi-Rule Chain Bonus",
                    "value": chain_breadth_bonus,
                    "detail": f"{distinct_rules_count} distinct detection rules triggered",
                },
                {
                    "factor": "MITRE Tactic Progression",
                    "value": tactic_diversity_bonus,
                    "detail": f"{len(distinct_tactics)} distinct ATT&CK tactics observed",
                },
            ],
            "formula": "clamp(0, 100, max_alert + chain_breadth_bonus + tactic_diversity_bonus)",
        },
    )
