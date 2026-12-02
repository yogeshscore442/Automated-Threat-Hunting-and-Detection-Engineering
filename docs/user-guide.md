# ThreatHunt-X User Guide

## 1. SOC Operations Overview
Displays live KPIs (total events, open alerts, correlated chains, open cases, active rules, hunts executed), UTC hourly event/alert timeline, telemetry provenance breakdown, top triggered rules, and top reporting hosts.

## 2. Telemetry & Collectors
- **Windows Live Collector**: Click **Poll Now** for an on-demand incremental poll or **Start Loop** for background polling. Channels inaccessible under standard user privileges (`Security`, `Microsoft-Windows-Sysmon/Operational`) clearly display `permission_denied` while `Microsoft-Windows-PowerShell/Operational` collects live telemetry.
- **Offline & Synthetic Datasets**: Replay `synthetic/apt_intrusion_chain.json`, `benign/normal_admin_baseline.json`, or `synthetic/network_dns_sample.csv` with one click.
- **Import EVTX / JSON / CSV**: Upload local `.evtx`, `.json`, `.jsonl`, or `.csv` captures with explicit provenance tagging.
- **Normalized Event Explorer**: Search events and click any row to inspect the full canonical JSON and preserved `raw_event`.

## 3. Alerts & Multi-Stage Correlations
- Review **Correlated Incident Chains** linking multi-stage attacks on the same host.
- Click any alert to view its **Explainable Risk Breakdown** (severity base, MITRE tactic bonus, privilege context, volume, and tuning adjustments).
- Triage alerts (`true_positive`, `false_positive`, `benign_admin`) with analyst notes, or click **Open Case** to create an investigation.

## 4. Detection Engineering
- Browse all 20+ Sigma-style rules, inspect YAML definitions, false-positive notes, and step-by-step investigation procedures.
- Toggle rules on/off, run rules manually across stored events, view the **Sigma Compatibility Matrix**, and manage **Detection Tuning & Allowlists**.

## 5. Threat Hunting
- Execute any of the **10 prebuilt hunting hypotheses** with one click.
- Use the **Structured Hunt Query Builder** to filter across hostname, username, Event ID, process, parent process, file hash, DNS query, destination IP, command line, and MITRE technique.

## 6. Cases, Timelines & Reports
- Inspect chronological incident timelines auto-populated from linked alerts and normalized events.
- Record analyst conclusions and timestamped notes.
- Export evidence-based **Markdown**, **HTML**, or **JSON** investigation reports directly to `reports/` and download them from the browser.
