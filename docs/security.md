# Security Architecture & Controls

1. **Parameterized Database Operations**: All hunting queries (`backend/app/hunting/engine.py`) and API filters use SQLAlchemy ORM bind parameters; raw SQL string interpolation is prohibited.
2. **Safe Parsing**: Windows Event XML is parsed with `defusedxml.ElementTree` to prevent XXE/entity expansion attacks. YAML rules are parsed strictly with `yaml.safe_load`.
3. **Path Traversal Protection**: Dataset replay (`POST /api/ingestion/replay`) resolves target paths and verifies containment inside `THREATHUNT_DATASETS_DIR`.
4. **Upload Size Bounds**: File uploads enforce `THREATHUNT_MAX_UPLOAD_BYTES` (default 25 MB).
5. **Least-Privilege Collector**: Never elevates privileges, disables Windows Defender/AV, or weakens event log ACLs. Inaccessible channels report `permission_denied`.
6. **Zero Hardcoded Secrets**: Configuration is externalized via `.env` / environment variables (`THREATHUNT_*`).
