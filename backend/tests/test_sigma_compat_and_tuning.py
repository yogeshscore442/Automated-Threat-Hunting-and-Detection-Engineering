"""Tests for Sigma compatibility validation and tuning allowlists."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from app.collectors import ParseBatchOutput, persist_ingestion_batch
from app.detection import (
    DetectionEngine,
    RuleValidationError,
    get_compatibility_matrix,
    validate_sigma_yaml_dict,
)
from app.models.detection import TuningRuleRecord
from app.normalizers import normalize_raw_record
from sqlalchemy.orm import Session


def test_compatibility_matrix_and_unsupported_rejection() -> None:
    matrix = get_compatibility_matrix()
    assert "supported_features" in matrix
    assert "unsupported_features_rejected_explicitly" in matrix

    bad_modifier_yaml = """
title: Unsupported Base64Offset Test
id: bad-001
status: experimental
description: Uses unsupported modifier
author: Test
logsource:
  product: windows
  service: powershell
detection:
  selection:
    ScriptBlockText|base64offset: Invoke-Expression
  condition: selection
level: medium
falsepositives:
  - Test
"""
    with pytest.raises(RuleValidationError, match="Unsupported modifier"):
        validate_sigma_yaml_dict(yaml.safe_load(bad_modifier_yaml), bad_modifier_yaml)

    bad_pipe_yaml = """
title: Unsupported Pipe Aggregation
id: bad-002
status: experimental
description: Uses raw Sigma pipe syntax
author: Test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection | count() > 5
level: medium
falsepositives:
  - Test
"""
    with pytest.raises(RuleValidationError, match="Pipe aggregation"):
        validate_sigma_yaml_dict(yaml.safe_load(bad_pipe_yaml), bad_pipe_yaml)


def test_tuning_allowlist_suppresses_benign_lsass_defender(db_session: Session, rules_dir: Path) -> None:
    engine = DetectionEngine(rules_dir)
    engine.load_rules(db_session)

    db_session.add(
        TuningRuleRecord(
            tuning_id="tune-test-defender",
            name="Allow Defender LSASS",
            target_rule_id="th-017-sensitive-process-access-lsass",
            reason="Verified Microsoft Defender binary",
            conditions={"SourceImage": "*\\ProgramData\\Microsoft\\Windows Defender\\*\\MsMpEng.exe"},
            enabled=True,
        )
    )
    db_session.commit()

    benign_evt = normalize_raw_record(
        {
            "event_id": 10,
            "source": "Sysmon",
            "hostname": "WS-01",
            "timestamp": "2026-12-02T10:00:00Z",
            "SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": "0x1010",
        },
        data_origin="replayed_dataset",
    )
    # Note: MsMpEng.exe is also in filter_legit; test custom process tuned explicitly
    db_session.add(
        TuningRuleRecord(
            tuning_id="tune-test-edr",
            name="Allow Custom EDR Agent",
            target_rule_id="th-017-sensitive-process-access-lsass",
            reason="Authorized EDR sensor",
            conditions={"SourceImage": "C:\\Program Files\\CustomEDR\\sensor.exe"},
            enabled=True,
        )
    )
    db_session.commit()

    tuned_evt = normalize_raw_record(
        {
            "event_id": 10,
            "source": "Sysmon",
            "hostname": "WS-01",
            "timestamp": "2026-12-02T10:01:00Z",
            "SourceImage": "C:\\Program Files\\CustomEDR\\sensor.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": "0x1010",
        },
        data_origin="replayed_dataset",
    )
    _, orm_events = persist_ingestion_batch(
        db_session,
        source_type="test",
        source_name="tuning_test",
        data_origin="replayed_dataset",
        parsed=ParseBatchOutput(events=[benign_evt, tuned_evt], errors=[], total_records=2),
    )

    res = engine.evaluate_events(db_session, orm_events)
    assert res["alerts_generated"] == 1
    assert res["alerts_suppressed"] == 1
    assert res["alerts"][0].suppressed is True
    assert res["alerts"][0].status == "benign_admin"
    assert res["alerts"][0].risk_score < 50.0
