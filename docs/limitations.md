# Known Limitations

1. **Standard-User Event Log ACLs**: Under a non-administrator Windows session (`IsAdmin: False`), `Security` and `Microsoft-Windows-Sysmon/Operational` channels return `Access is denied.` until run elevated or granted `Event Log Readers` + Sysmon channel ACL access. `Microsoft-Windows-PowerShell/Operational` and offline EVTX/JSON/CSV replay operate without elevation.
2. **Sigma Feature Subset**: Legacy Sigma v1 `near` operators, statistical pipe aggregations (`| count()`), `base64offset`, `wide`/`utf16le`, `fieldref`, and non-Windows logsources are intentionally unsupported and rejected explicitly at validation time.
3. **Single-Host SQLite Concurrency**: SQLite in WAL mode is ideal for single-workstation SOC labs (~16 GB RAM); high-volume multi-node enterprise ingestion would require migrating `THREATHUNT_DATABASE_URL` to PostgreSQL.
4. **Local MITRE ATT&CK Catalog**: Technique metadata is stored locally (`backend/app/intelligence/mitre.py`) rather than fetched dynamically from MITRE TAXII servers, ensuring full offline operation.
