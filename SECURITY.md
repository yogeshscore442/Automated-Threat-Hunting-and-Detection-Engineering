# Security Policy

## Scope & Safe Usage

ThreatHunt-X is a defensive Blue Team, SOC Operations, and Detection Engineering platform designed strictly for:

- Authorized local endpoint telemetry collection and analysis
- Offline EVTX / JSON / CSV dataset replay and forensic investigation
- Harmless local telemetry generation and detection validation

## Security Controls in This Codebase

- **No arbitrary SQL or code execution**: Hunting queries use parameterized SQLAlchemy expressions only.
- **No hardcoded credentials or secrets**: Configuration is loaded from environment variables (`.env`).
- **Least privilege**: Live Windows Event Log collectors gracefully degrade with explicit `permission_denied` status when channels such as `Security` or `Microsoft-Windows-Sysmon/Operational` require elevated privileges or `Event Log Readers` membership; the platform never attempts privilege escalation or security control bypass.
- **Safe file handling**: Uploaded EVTX, JSON, and CSV datasets are size-bounded, validated, and parsed safely without `eval`, `exec`, or unsafe YAML deserialization (`yaml.safe_load` only).
- **Localhost binding by default**: Backend binds to `127.0.0.1` unless explicitly configured otherwise.

## Reporting a Vulnerability

If you discover a security vulnerability in ThreatHunt-X, please open a private security advisory or contact the repository maintainer with steps to reproduce, affected components, and impact assessment.
