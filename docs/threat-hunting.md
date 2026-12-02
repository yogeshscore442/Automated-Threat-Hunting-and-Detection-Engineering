# Threat Hunting Methodology & Hypotheses

ThreatHunt-X implements hypothesis-driven proactive threat hunting using safe, parameterized SQLAlchemy queries (`backend/app/hunting/engine.py`) with zero arbitrary SQL execution.

## Prebuilt Hunting Hypotheses (`rules/custom/hunting_hypotheses.yaml`)

1. **hunt-001-compromised-account**: Possible Compromised User Account (`4625` / `4624` / `4740`)
2. **hunt-002-privilege-assignment**: Unusual Administrative Privilege Assignment (`4672` / `4732`)
3. **hunt-003-suspicious-process-execution**: Suspicious Process Execution From Staging Paths (`Temp` / `Public`)
4. **hunt-004-powershell-abuse**: Potential PowerShell Script Block Abuse (`4104` / `4103`)
5. **hunt-005-persistence-modifications**: Unusual Persistence-Related Modifications (`CurrentVersion\Run` / `4697` / `4698`)
6. **hunt-006-parent-child-anomalies**: Suspicious Parent-Child Process Behavior (Office/WMI -> shells)
7. **hunt-007-remote-service-activity**: Possible Remote Service or Lateral Movement Activity (`4697` / `4648`)
8. **hunt-008-outbound-network**: Unusual Outbound Network Communication (Sysmon `3`)
9. **hunt-009-dns-anomalies**: Suspicious DNS Queries & Potential Tunneling (Sysmon `22`)
10. **hunt-010-credential-access-lsass**: Credential Access & Defense Evasion Telemetry (Sysmon `10` / `1102` / `4719`)
