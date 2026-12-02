# Detection Engineering & Sigma Compatibility

## 1. Detection Engineering Lifecycle

1. **Authoring**: Rules are stored as YAML under `rules/sigma/` with UUID `id`, readable `name` slug, `rule_version`, `falsepositives`, `required_telemetry`, `investigation_steps`, and MITRE ATT&CK tags (`attack.tXXXX`).
2. **Validation**: `backend/app/detection/sigma_compat.py` validates rules using `pySigma` (`SigmaRule.from_yaml`) and verifies modifiers/logsource/conditions against the ThreatHunt-X compatibility matrix. Unsupported rules fail explicitly with `is_valid = False` and `validation_error`.
3. **Testing**: Every rule has positive, negative, and boundary test fixtures in `backend/tests/test_detection_rules_library.py`.
4. **Tuning**: Verified benign administrative activity is suppressed via `rules/tuning/` or the UI/API tuning rules without altering core rule logic, preserving suppression audit logs.

## 2. Sigma Compatibility Matrix

| Feature | Status | Details |
|---|---|---|
| Core Metadata (`id`, `name`, `title`, `description`, `author`, `status`, `level`, `tags`, `falsepositives`, `references`) | **Supported** | Validated via `pySigma` + custom metadata checks |
| Windows Logsources (`security`, `sysmon`, `powershell`, 14 categories) | **Supported** | Mapped to canonical `source` and `event_id` sets |
| String Modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `base64`, `windash`, `cidr`) | **Supported** | Unit tested across rules |
| Wildcards (`*`, `?`) | **Supported** | Evaluated via `fnmatchcase` |
| Boolean Conditions (`and`, `or`, `not`, parentheses, `1 of`, `all of`) | **Supported** | Recursive-descent parser validated at load time |
| Temporal Aggregation (`aggregation:` block) | **Supported (Extension)** | `count`, `distinct_count`, `sequence_failed_then_success` |
| Raw Sigma pipe aggregations (`| count() > N`) | **Unsupported (Rejected)** | Rejected explicitly; use `aggregation:` block |
| Modifiers (`base64offset`, `wide`, `utf16le`, `fieldref`, `expand`) | **Unsupported (Rejected)** | Rejected explicitly at rule load time |
| Legacy `near` operator / Non-Windows products | **Unsupported (Rejected)** | Rejected explicitly at rule load time |
