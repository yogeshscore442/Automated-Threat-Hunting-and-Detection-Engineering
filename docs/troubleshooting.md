# Troubleshooting Guide

## 1. Live Collector Reports `permission_denied` on `Security` or `Sysmon`
- **Cause**: Windows restricts `Security` and `Microsoft-Windows-Sysmon/Operational` event channels to Administrators (or `Event Log Readers` / custom `wevtutil sl` ACLs).
- **Resolution**: Either run an authorized elevated terminal for live collection, export `.evtx` via Event Viewer and upload it in **Telemetry & Collectors**, or use **Offline & Synthetic Datasets** replay mode.

## 2. Port 8000 Conflict
- **Cause**: Splunk (`splunkd`) or another local service occupies port `8000`.
- **Resolution**: ThreatHunt-X defaults to port `8001`. If `8001` is also busy, set `THREATHUNT_PORT=8002` in `.env` and update the proxy target in `frontend/vite.config.ts`.

## 3. Frontend Shows "Disconnected"
- **Cause**: FastAPI backend is not running on `127.0.0.1:8001`.
- **Resolution**: Start uvicorn from the project root:
  `$env:PYTHONPATH = "backend"; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001`
