"""Local MITRE ATT&CK Enterprise knowledge base and coverage mapper."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MitreTechniqueInfo:
    technique_id: str
    name: str
    tactic: str
    description: str
    mitigations: tuple[str, ...]
    data_sources: tuple[str, ...]


MITRE_TACTIC_ORDER: list[str] = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

MITRE_TECHNIQUES: dict[str, MitreTechniqueInfo] = {
    "T1110": MitreTechniqueInfo(
        technique_id="T1110",
        name="Brute Force",
        tactic="credential-access",
        description="Adversaries may use brute force techniques to gain access to accounts when passwords are unknown.",
        mitigations=("Account Use Policies (M1036)", "Multi-factor Authentication (M1032)"),
        data_sources=("Windows Security 4625", "Windows Security 4624", "Windows Security 4740"),
    ),
    "T1110.001": MitreTechniqueInfo(
        technique_id="T1110.001",
        name="Brute Force: Password Guessing",
        tactic="credential-access",
        description="Repeated logon attempts guessing passwords against a single account.",
        mitigations=("Account Lockout Policies", "MFA"),
        data_sources=("Windows Security 4625", "Windows Security 4624"),
    ),
    "T1110.003": MitreTechniqueInfo(
        technique_id="T1110.003",
        name="Brute Force: Password Spraying",
        tactic="credential-access",
        description="Attempting a single or few common passwords across many distinct accounts to avoid lockouts.",
        mitigations=("Account Use Policies (M1036)", "Password Policies (M1027)"),
        data_sources=("Windows Security 4625",),
    ),
    "T1078": MitreTechniqueInfo(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="privilege-escalation",
        description="Adversaries may obtain and abuse credentials of existing accounts for initial access or privilege escalation.",
        mitigations=("Privileged Account Management (M1026)", "Audit (M1047)"),
        data_sources=("Windows Security 4624", "Windows Security 4648", "Windows Security 4672"),
    ),
    "T1136": MitreTechniqueInfo(
        technique_id="T1136",
        name="Create Account",
        tactic="persistence",
        description="Adversaries may create an account to maintain access to victim systems.",
        mitigations=("Privileged Account Management (M1026)", "Operating System Configuration (M1028)"),
        data_sources=("Windows Security 4720",),
    ),
    "T1136.001": MitreTechniqueInfo(
        technique_id="T1136.001",
        name="Create Account: Local Account",
        tactic="persistence",
        description="Creation of a new local user account on a Windows host.",
        mitigations=("Privileged Account Management (M1026)",),
        data_sources=("Windows Security 4720", "Sysmon 1"),
    ),
    "T1098": MitreTechniqueInfo(
        technique_id="T1098",
        name="Account Manipulation",
        tactic="persistence",
        description="Adversaries may manipulate accounts, such as adding users to privileged local groups.",
        mitigations=("Privileged Account Management (M1026)",),
        data_sources=("Windows Security 4732",),
    ),
    "T1543.003": MitreTechniqueInfo(
        technique_id="T1543.003",
        name="Create or Modify System Process: Windows Service",
        tactic="persistence",
        description="Adversaries may create or modify Windows services to repeatedly execute malicious payloads.",
        mitigations=("Restrict File and Directory Permissions", "Service Binary Integrity"),
        data_sources=("Windows Security 4697", "Sysmon 1"),
    ),
    "T1053.005": MitreTechniqueInfo(
        technique_id="T1053.005",
        name="Scheduled Task/Job: Scheduled Task",
        tactic="persistence",
        description="Adversaries may abuse Windows Task Scheduler to execute programs at startup or on a schedule.",
        mitigations=("Privileged Account Management (M1026)", "Audit (M1047)"),
        data_sources=("Windows Security 4698", "Sysmon 1"),
    ),
    "T1059.001": MitreTechniqueInfo(
        technique_id="T1059.001",
        name="Command and Scripting Interpreter: PowerShell",
        tactic="execution",
        description="Adversaries may abuse PowerShell commands and scripts for execution.",
        mitigations=("Disable or Remove Feature (M1042)", "Code Signing (M1045)"),
        data_sources=("PowerShell 4103", "PowerShell 4104", "Sysmon 1", "Windows Security 4688"),
    ),
    "T1027": MitreTechniqueInfo(
        technique_id="T1027",
        name="Obfuscated Files or Information",
        tactic="defense-evasion",
        description="Adversaries may obfuscate payloads, such as Base64-encoded PowerShell commands.",
        mitigations=("Behavior Prevention on Endpoint (M1040)",),
        data_sources=("PowerShell 4104", "Sysmon 1", "Windows Security 4688"),
    ),
    "T1059.003": MitreTechniqueInfo(
        technique_id="T1059.003",
        name="Command and Scripting Interpreter: Windows Command Shell",
        tactic="execution",
        description="Adversaries may abuse cmd.exe to execute commands and scripts.",
        mitigations=("Execution Prevention (M1038)",),
        data_sources=("Sysmon 1", "Windows Security 4688"),
    ),
    "T1566.001": MitreTechniqueInfo(
        technique_id="T1566.001",
        name="Phishing: Spearphishing Attachment",
        tactic="initial-access",
        description="Malicious Office documents or attachments spawning child command interpreters.",
        mitigations=("Attack Surface Reduction (ASR)", "User Training (M1017)"),
        data_sources=("Sysmon 1", "Windows Security 4688"),
    ),
    "T1204.002": MitreTechniqueInfo(
        technique_id="T1204.002",
        name="User Execution: Malicious File",
        tactic="execution",
        description="User-triggered execution leading to binaries dropped or run from user-writable temp paths.",
        mitigations=("Execution Prevention (M1038)",),
        data_sources=("Sysmon 1", "Sysmon 11"),
    ),
    "T1547.001": MitreTechniqueInfo(
        technique_id="T1547.001",
        name="Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        tactic="persistence",
        description="Adversaries may achieve persistence by adding a program to Run/RunOnce registry keys.",
        mitigations=("Behavior Prevention on Endpoint", "Registry Access Auditing"),
        data_sources=("Sysmon 12", "Sysmon 13", "Sysmon 14"),
    ),
    "T1071.004": MitreTechniqueInfo(
        technique_id="T1071.004",
        name="Application Layer Protocol: DNS",
        tactic="command-and-control",
        description="Adversaries may communicate using DNS queries for C2 or exfiltration.",
        mitigations=("Network Intrusion Prevention (M1031)",),
        data_sources=("Sysmon 22",),
    ),
    "T1071.001": MitreTechniqueInfo(
        technique_id="T1071.001",
        name="Application Layer Protocol: Web Protocols",
        tactic="command-and-control",
        description="Adversaries may communicate over HTTP/S or non-standard outbound ports from scripting tools.",
        mitigations=("Filter Network Traffic (M1037)",),
        data_sources=("Sysmon 3",),
    ),
    "T1003.001": MitreTechniqueInfo(
        technique_id="T1003.001",
        name="OS Credential Dumping: LSASS Memory",
        tactic="credential-access",
        description="Adversaries may attempt to access credential material stored in lsass.exe process memory.",
        mitigations=("Credential Access Protection (M1043)", "Privileged Process Integrity"),
        data_sources=("Sysmon 10",),
    ),
    "T1562.002": MitreTechniqueInfo(
        technique_id="T1562.002",
        name="Impair Defenses: Disable Windows Event Logging",
        tactic="defense-evasion",
        description="Adversaries may modify audit policies to blind defenders to subsequent activity.",
        mitigations=("Restrict Registry Permissions", "Audit Policy Monitoring"),
        data_sources=("Windows Security 4719",),
    ),
    "T1070.001": MitreTechniqueInfo(
        technique_id="T1070.001",
        name="Indicator Removal: Clear Windows Event Logs",
        tactic="defense-evasion",
        description="Adversaries may clear Windows Event Logs to conceal intrusion activity.",
        mitigations=("Restrict File and Directory Permissions", "Remote Log Forwarding"),
        data_sources=("Windows Security 1102", "Sysmon 1"),
    ),
    "T1055": MitreTechniqueInfo(
        technique_id="T1055",
        name="Process Injection",
        tactic="defense-evasion",
        description="Adversaries may inject code into processes via remote threads or process hollowing/tampering.",
        mitigations=("Behavior Prevention on Endpoint (M1040)",),
        data_sources=("Sysmon 8", "Sysmon 25"),
    ),
    "T1055.012": MitreTechniqueInfo(
        technique_id="T1055.012",
        name="Process Injection: Process Hollowing",
        tactic="defense-evasion",
        description="Creating a suspended process and unmapping/replacing its image (detected by Sysmon 25).",
        mitigations=("Behavior Prevention on Endpoint (M1040)",),
        data_sources=("Sysmon 25",),
    ),
}


def extract_mitre_from_tags(tags: list[str] | None) -> tuple[list[str], list[str]]:
    """Extract normalized MITRE technique IDs (Txxxx[.xxx]) and tactics from Sigma tags."""
    techniques: list[str] = []
    tactics: list[str] = []
    for tag in tags or []:
        t = str(tag).strip().lower()
        if not t.startswith("attack."):
            continue
        val = t[len("attack.") :]
        if val.startswith("t") and len(val) >= 5 and val[1:5].isdigit():
            tech_id = val.upper()
            if tech_id not in techniques:
                techniques.append(tech_id)
                info = MITRE_TECHNIQUES.get(tech_id)
                if info and info.tactic not in tactics:
                    tactics.append(info.tactic)
        elif val.replace("_", "-") in MITRE_TACTIC_ORDER:
            tac = val.replace("_", "-")
            if tac not in tactics:
                tactics.append(tac)
    return techniques, tactics


def enrich_technique(technique_id: str) -> dict[str, Any]:
    tid = technique_id.upper()
    info = MITRE_TECHNIQUES.get(tid)
    if info:
        return {
            "technique_id": info.technique_id,
            "name": info.name,
            "tactic": info.tactic,
            "description": info.description,
            "mitigations": list(info.mitigations),
            "data_sources": list(info.data_sources),
        }
    return {
        "technique_id": tid,
        "name": f"Technique {tid}",
        "tactic": "unknown",
        "description": "Mapped via rule tag; see MITRE ATT&CK Enterprise matrix.",
        "mitigations": [],
        "data_sources": [],
    }
