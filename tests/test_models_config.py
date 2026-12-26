"""Unit tests for data models, utility helpers, and configuration validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from winmon.config import load_agent_config, load_detection_rules, load_policy_config
from winmon.models import (
    Alert,
    EventClassification,
    Finding,
    ProcessRecord,
    ServiceRecord,
    Severity,
)
from winmon.utils import (
    compute_canonical_sha256,
    extract_executable_path,
    normalize_path,
    path_matches_any_prefix,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_default_configs_load_cleanly() -> None:
    agent_cfg = load_agent_config(root_dir=PROJECT_ROOT)
    assert agent_cfg.monitoring_mode == "polling"
    assert agent_cfg.polling_interval_seconds > 0

    policy_cfg = load_policy_config(agent_cfg.paths.policies_file)
    assert len(policy_cfg.process_whitelist) > 0
    assert len(policy_cfg.suspicious_parent_child_pairs) > 0

    rules = load_detection_rules(agent_cfg.paths.rules_file)
    rule_ids = {r.rule_id for r in rules}
    assert "PROC-LINEAGE-001" in rule_ids
    assert "SVC-NEW-002" in rule_ids
    assert "SVC-MOD-001" in rule_ids


def test_process_record_roundtrip_and_keys() -> None:
    rec = ProcessRecord(
        pid=1234,
        name="powershell.exe",
        ppid=567,
        parent_name="winword.exe",
        exe_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        cmdline=["powershell.exe", "-NoProfile"],
        create_time=1700000000.5,
        data_source="synthetic",
    )
    restored = ProcessRecord.from_dict(rec.to_dict())
    assert restored.pid == 1234
    assert restored.cmdline_str == "powershell.exe -NoProfile"
    assert restored.stable_key == (
        r"powershell.exe|c:\windows\system32\windowspowershell\v1.0\powershell.exe"
    )
    assert restored.instance_key == "1234|1700000000.500"


def test_service_record_roundtrip() -> None:
    svc = ServiceRecord(
        name="Spooler",
        display_name="Print Spooler",
        status="running",
        startup_type="auto",
        binary_path=r"C:\Windows\System32\spoolsv.exe",
        account="LocalSystem",
    )
    restored = ServiceRecord.from_dict(svc.to_dict())
    assert restored.stable_key == "spooler"
    assert restored.account == "LocalSystem"


def test_alert_from_finding_and_severity_ranking() -> None:
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.LOW.rank > Severity.INFORMATIONAL.rank

    finding = Finding(
        rule_id="PROC-LINEAGE-001",
        rule_name="Suspicious Parent-Child",
        severity=Severity.HIGH.value,
        category="Parent-Child Anomaly",
        event_classification=EventClassification.SUSPICIOUS.value,
        reason="winword.exe spawned powershell.exe",
        recommended_action="Investigate",
        verification_status="Synthetic Test Data",
        timestamp="2026-12-26T00:00:00+00:00",
        process_name="powershell.exe",
        pid=200,
        ppid=100,
        parent_name="winword.exe",
        data_source="synthetic",
    )
    alert = Alert.from_finding(finding, event_id="EVT-0001")
    assert alert.event_id == "EVT-0001"
    assert alert.to_dict()["rule_id"] == "PROC-LINEAGE-001"


def test_path_helpers() -> None:
    assert extract_executable_path(r'"C:\Program Files\App\svc.exe" --flag') == (
        r"C:\Program Files\App\svc.exe"
    )
    assert extract_executable_path(r"C:\Windows\system32\svchost.exe -k netsvcs") == (
        r"C:\Windows\system32\svchost.exe"
    )
    assert extract_executable_path(None) is None
    assert normalize_path(r"\??\C:/Windows/System32/cmd.exe") == (
        r"c:\windows\system32\cmd.exe"
    )
    assert normalize_path(r"\SystemRoot\System32\drivers\etc.sys").endswith(
        r"\system32\drivers\etc.sys"
    )
    assert normalize_path(r"System32\svchost.exe").endswith(
        r"\system32\svchost.exe"
    )
    assert path_matches_any_prefix(
        r"C:\Users\Public\tool.exe", [r"C:\Users\Public\\"]
    )


def test_invalid_configs_raise_clear_errors(tmp_path: Path) -> None:
    bad_agent = tmp_path / "agent.json"
    bad_agent.write_text(json.dumps({"polling_interval_seconds": -1, "paths": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="polling_interval_seconds"):
        load_agent_config(config_path=bad_agent, root_dir=tmp_path)

    bad_policy = tmp_path / "policy.json"
    bad_policy.write_text(
        json.dumps({"suspicious_name_patterns": [{"pattern": "[unclosed"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid regex"):
        load_policy_config(bad_policy)

    bad_rules = tmp_path / "rules.json"
    dup_rule = {
        "rule_id": "DUP-1",
        "name": "Rule",
        "description": "Desc",
        "category": "Test",
        "event_classification": "Observed Event",
        "severity": "Low",
        "conditions": {"type": "test"},
        "recommended_action": "None",
    }
    bad_rules.write_text(json.dumps({"rules": [dup_rule, dup_rule]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate rule_id"):
        load_detection_rules(bad_rules)


def test_missing_config_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_agent_config(config_path=tmp_path / "missing.json", root_dir=tmp_path)


def test_canonical_hash_is_deterministic() -> None:
    h1 = compute_canonical_sha256({"b": 1, "a": 2})
    h2 = compute_canonical_sha256({"a": 2, "b": 1})
    assert h1 == h2
