"""Unit and synthetic detection tests for analysis, baseline, diff, and rules engine."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from winmon.analysis.authorization import AuthorizationAnalyzer
from winmon.analysis.process_tree import ProcessTreeAnalyzer
from winmon.analysis.service_auditor import ServiceAuditor
from winmon.baseline import BaselineError, BaselineManager
from winmon.change_detector import compare_processes, compare_services
from winmon.config import load_detection_rules, load_policy_config
from winmon.models import ProcessRecord, ServiceRecord
from winmon.rules_engine import DetectionRulesEngine

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _load_defaults():
    policy = load_policy_config(PROJECT_ROOT / "config" / "policies.json")
    rules = load_detection_rules(PROJECT_ROOT / "config" / "rules.json")
    return policy, rules


def test_synthetic_parent_child_chains_and_multilevel_tree() -> None:
    policy, rules = _load_defaults()
    procs = [
        ProcessRecord(pid=100, name="explorer.exe", ppid=1, create_time=100.0, data_source="synthetic"),
        ProcessRecord(pid=200, name="winword.exe", ppid=100, parent_name="explorer.exe", create_time=110.0, data_source="synthetic"),
        ProcessRecord(
            pid=300,
            name="powershell.exe",
            ppid=200,
            parent_name="winword.exe",
            exe_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            cmdline="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
            create_time=120.0,
            data_source="synthetic",
        ),
        ProcessRecord(pid=400, name="excel.exe", ppid=100, parent_name="explorer.exe", create_time=115.0, data_source="synthetic"),
        ProcessRecord(
            pid=500,
            name="cmd.exe",
            ppid=400,
            parent_name="excel.exe",
            exe_path=r"C:\Windows\System32\cmd.exe",
            create_time=125.0,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=600,
            name="python.exe",
            ppid=200,
            parent_name="winword.exe",
            exe_path=r"C:\Users\Public\python.exe",
            create_time=130.0,
            data_source="synthetic",
        ),
    ]

    analyzer = ProcessTreeAnalyzer(policy)
    tree, events = analyzer.analyze(procs)
    assert tree.get_chain(300) == ["explorer.exe", "winword.exe", "powershell.exe"]

    engine = DetectionRulesEngine(rules)
    findings = engine.evaluate(lineage_events=events)
    rule_hits = {(f.rule_id, f.process_name) for f in findings}
    assert ("PROC-LINEAGE-001", "powershell.exe") in rule_hits
    assert ("PROC-LINEAGE-001", "cmd.exe") in rule_hits
    assert ("PROC-LINEAGE-002", "python.exe") in rule_hits
    assert ("PROC-LINEAGE-003", "python.exe") in rule_hits


def test_authorization_whitelist_blacklist_exclusions_and_patterns() -> None:
    policy, rules = _load_defaults()
    policy.process_blacklist.append("eviltool.exe")

    procs = [
        # Legitimate whitelisted + excluded process
        ProcessRecord(
            pid=10,
            name="svchost.exe",
            exe_path=r"C:\Windows\System32\svchost.exe",
            signature_status="Valid",
            data_source="synthetic",
        ),
        # Masquerading whitelisted name in temp directory
        ProcessRecord(
            pid=11,
            name="svchost.exe",
            exe_path=r"C:\Users\Public\svchost.exe",
            signature_status="NotSigned",
            data_source="synthetic",
        ),
        # Blacklisted process
        ProcessRecord(
            pid=12,
            name="eviltool.exe",
            exe_path=r"C:\Users\Public\eviltool.exe",
            signature_status="NotSigned",
            data_source="synthetic",
        ),
        # Double extension masquerade
        ProcessRecord(
            pid=13,
            name="invoice.pdf.exe",
            exe_path=r"C:\Windows\Temp\invoice.pdf.exe",
            signature_status="NotSigned",
            data_source="synthetic",
        ),
        # Access-denied signature check should NOT trigger unsigned rule
        ProcessRecord(
            pid=14,
            name="protected.exe",
            exe_path=None,
            signature_status="Unavailable",
            access_denied_fields=["exe_path"],
            data_source="synthetic",
        ),
    ]

    auth = AuthorizationAnalyzer(policy)
    assessments = auth.assess_all(procs, baseline_keys=set())
    engine = DetectionRulesEngine(rules)
    findings = engine.evaluate(auth_assessments=assessments)

    by_proc: dict[str, set[str]] = {}
    for f in findings:
        key = f"{f.process_name}@{f.pid}"
        by_proc.setdefault(key, set()).add(f.rule_id)

    assert by_proc.get("svchost.exe@10", set()) == set()  # excluded & whitelisted
    assert "PROC-PATH-001" in by_proc["svchost.exe@11"]
    assert "PROC-AUTH-002" in by_proc["svchost.exe@11"]
    assert "PROC-AUTH-003" in by_proc["svchost.exe@11"]
    assert "PROC-AUTH-001" in by_proc["eviltool.exe@12"]
    assert "PROC-NAME-001" in by_proc["invoice.pdf.exe@13"]
    assert "PROC-AUTH-003" not in by_proc.get("protected.exe@14", set())


def test_baseline_diff_service_audit_and_all_service_rules(tmp_path: Path) -> None:
    policy, rules = _load_defaults()
    mgr = BaselineManager(tmp_path / "baselines")

    base_services = [
        ServiceRecord(
            name="LegitSvc",
            display_name="Legitimate Service",
            startup_type="manual",
            binary_path=r"C:\Program Files\Legit\svc.exe",
            executable_path=r"C:\Program Files\Legit\svc.exe",
            account="LocalSystem",
            data_source="synthetic",
        ),
        ServiceRecord(
            name="RemovedSvc",
            display_name="Old Service",
            startup_type="manual",
            binary_path=r"C:\Program Files\Old\old.exe",
            executable_path=r"C:\Program Files\Old\old.exe",
            account="LocalSystem",
            data_source="synthetic",
        ),
    ]
    base_bl, _ = mgr.save_service_baseline(base_services, data_source="synthetic")

    curr_services = [
        # Modified binary_path, startup_type, account
        ServiceRecord(
            name="LegitSvc",
            display_name="Legitimate Service",
            startup_type="auto",
            binary_path=r"C:\Users\Public\hijack.exe",
            executable_path=r"C:\Users\Public\hijack.exe",
            account=r"HOST\CustomUser",
            signature_status="NotSigned",
            security_findings=["Everyone: SERVICE_CHANGE_CONFIG"],
            data_source="synthetic",
        ),
        # New auto-start service
        ServiceRecord(
            name="UnknownServiceXYZ",
            display_name="Unknown Persist Service",
            startup_type="auto",
            binary_path=r"C:\Windows\Temp\persist.exe",
            executable_path=r"C:\Windows\Temp\persist.exe",
            account="LocalSystem",
            signature_status="NotSigned",
            data_source="synthetic",
        ),
        # New manual service
        ServiceRecord(
            name="ManualTestSvc",
            startup_type="manual",
            binary_path=r"C:\Program Files\Vendor\tool.exe",
            executable_path=r"C:\Program Files\Vendor\tool.exe",
            account="LocalSystem",
            signature_status="Valid",
            data_source="synthetic",
        ),
    ]

    svc_diff = compare_services(base_bl, curr_services)
    auditor = ServiceAuditor(policy)
    svc_assessments = auditor.audit_all(curr_services)
    engine = DetectionRulesEngine(rules)
    findings = engine.evaluate(service_assessments=svc_assessments, service_diff=svc_diff)

    hits = {(f.rule_id, f.service_name) for f in findings}
    assert ("SVC-NEW-002", "UnknownServiceXYZ") in hits
    assert ("SVC-NEW-001", "ManualTestSvc") in hits
    assert ("SVC-REM-001", "RemovedSvc") in hits
    assert ("SVC-MOD-001", "LegitSvc") in hits
    assert ("SVC-MOD-002", "LegitSvc") in hits
    assert ("SVC-MOD-003", "LegitSvc") in hits
    assert ("SVC-CFG-001", "LegitSvc") in hits
    assert ("SVC-CFG-002", "LegitSvc") in hits
    assert ("SVC-CFG-003", "LegitSvc") in hits
    assert ("SVC-PERM-001", "LegitSvc") in hits


def test_baseline_missing_corrupted_and_tampered_handling(tmp_path: Path) -> None:
    mgr = BaselineManager(tmp_path / "baselines")

    # Missing baseline
    bl, err = mgr.try_load("process")
    assert bl is None and err is not None

    # Save valid baseline then tamper
    _, saved_path = mgr.save_process_baseline(
        [ProcessRecord(pid=1, name="explorer.exe", exe_path=r"C:\Windows\explorer.exe", data_source="synthetic")],
        data_source="synthetic",
    )
    loaded = mgr.load("process")
    assert loaded.record_count == 1

    # Tamper with record without updating digest
    raw = json.loads(saved_path.read_text(encoding="utf-8"))
    raw["records"][0]["name"] = "tampered.exe"
    saved_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(BaselineError, match="SHA-256"):
        mgr.load("process")

    # Corrupt JSON
    saved_path.write_text("{broken json", encoding="utf-8")
    with pytest.raises(BaselineError, match="Malformed JSON"):
        mgr.load("process")


def test_process_diff_added_and_disabled_rule_ignored(tmp_path: Path) -> None:
    policy, rules = _load_defaults()
    mgr = BaselineManager(tmp_path / "baselines")
    base_bl, _ = mgr.save_process_baseline(
        [ProcessRecord(pid=1, name="old.exe", exe_path=r"C:\Windows\System32\old.exe", data_source="synthetic")],
        data_source="synthetic",
    )
    curr = [ProcessRecord(pid=2, name="new.exe", exe_path=r"C:\Users\Public\new.exe", data_source="synthetic")]
    diff = compare_processes(base_bl, curr)
    assert len(diff.added) == 1
    assert len(diff.removed) == 1

    engine = DetectionRulesEngine(rules)
    findings = engine.evaluate(process_diff=diff)
    rule_ids = {f.rule_id for f in findings}
    assert "PROC-BASE-001" in rule_ids
    assert "PROC-BASE-002" not in rule_ids  # disabled by default in rules.json
