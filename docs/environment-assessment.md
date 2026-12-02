# Phase 0: Environment Assessment

**Assessment Date:** 2026-12-02  
**Workspace:** `c:\Users\YOGESH\Downloads\Automated Threat Hunting and Detection Engineering`  
**Assessed User Context:** `LAPTOP-OUBJLUDB\YOGESH` (Standard User, `IsAdmin: False`)

---

## 1. Host System Resources

| Metric | Observed Value |
|---|---|
| Operating System | Microsoft Windows 11 Home Single Language (Build 10.0.26300, 64-bit) |
| Total Physical Memory | ~15.63 GB (`16,387,060 KB`) |
| Available Physical Memory (at check time) | ~2.11 GB (`2,209,324 KB`) |
| Disk Free Space (`C:`) | ~62.43 GB (`67,037,179,904 bytes`) |
| Virtualization / Heavyweight Infra | None required (SQLite + local FastAPI + Vite dev/static) |

**Assessment:** System has ~16 GB RAM and ~62 GB free disk space. Lightweight SQLite + FastAPI + React/Vite architecture fits comfortably without Docker, Elasticsearch, or Redis.

---

## 2. Installed Development Toolchain

| Tool | Observed Version | Notes |
|---|---|---|
| Python (default `python`) | `3.10.11` | Available |
| Python 3.11 (`py -3.11`) | `3.11.9` (64-bit) | Selected for project `.venv` |
| Python 3.13 / 3.14 (`py`) | `3.13`, `3.14` | Present on host; 3.11 chosen for dependency stability (`python-evtx`, `pysigma`, `pywin32`) |
| Node.js | `v22.23.3` | Compatible with Vite 5/6 + React 18/19 + TypeScript |
| npm | `10.9.9` | Available |
| Git | `2.56.0.windows.4` | Available; workspace not yet initialized as a Git repo |

---

## 3. Windows Event Log & Sysmon Availability

| Telemetry Channel | Service / Channel State | Standard User Read Access | Finding |
|---|---|---|---|
| `Sysmon64` Service | `Running` | N/A | Sysmon64 is installed and actively running |
| `Microsoft-Windows-Sysmon/Operational` | Present | **Denied** (`Access is denied.`) | Requires Administrator or `Event Log Readers` group + channel ACL |
| `Security` | Present | **Denied** (`Access is denied.`) | Standard Windows security boundary; requires Administrator or `SeSecurityPrivilege` |
| `Microsoft-Windows-PowerShell/Operational` | Present | **Accessible** (verified Event ID 4104 read) | Readable without elevation |
| `System` | Present | **Accessible** (verified Event ID 10118 read) | Readable without elevation |
| `Application` | Present | **Accessible** (verified Event ID 1001 read) | Readable without elevation |

**Design Implication:**
1. The live collector **must** inspect each channel independently and report granular health (`healthy`, `permission_denied`, `unavailable`).
2. Under standard user privileges, `Microsoft-Windows-PowerShell/Operational` can be collected live, while `Security` and `Microsoft-Windows-Sysmon/Operational` accurately report `permission_denied` with remediation guidance (run elevated or grant read access via authorized admin workflow) rather than crashing or faking events.
3. Offline EVTX, JSON, and CSV replay mode (`offline_evtx`, `replayed_dataset`, `synthetic`) works completely without administrator privileges.

---

## 4. Network & Port Conflicts

| Port | Status at Assessment | Owning Process | Impact |
|---|---|---|---|
| `8000` | **IN USE (`Listen` on `0.0.0.0:8000`)** | `splunkd` (PID `5856`) | **Conflict identified!** Default FastAPI port 8000 conflicts with local Splunk daemon (`splunkd`). |
| `8001` | Free | — | Selected as ThreatHunt-X default backend API port (`THREATHUNT_PORT=8001`). |
| `5173` | Free | — | Selected as Vite React frontend dev server port. |

---

## 5. Privilege & Security Boundary Assessment

- Current session is non-privileged (`IsAdmin: False`).
- No antivirus or Windows Defender settings will be modified.
- No Windows services or audit policies will be altered without explicit user approval.
- All validation will use:
  1. Live non-privileged PowerShell/System/Application logs where accessible,
  2. Offline binary `.evtx`, JSON, and CSV datasets with explicit `data_origin` provenance,
  3. Harmless local telemetry simulations (standard benign commands/file writes with cleanup).
