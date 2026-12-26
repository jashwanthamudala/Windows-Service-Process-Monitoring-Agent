"""Unit tests for process collector, service collector helpers, and signature cache."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil

from winmon.collectors.process_collector import (
    ProcessCollector,
    StaticProcessProvider,
    _resolve_parent_names,
)
from winmon.collectors.service_collector import (
    StaticServiceProvider,
    analyze_sddl_for_broad_rights,
    evaluate_access_mask,
)
from winmon.models import ProcessRecord, ServiceRecord
from winmon.signature import SignatureChecker, SignatureResult


def test_resolve_parent_names_handles_pid_reuse() -> None:
    parent = ProcessRecord(pid=100, name="winword.exe", create_time=1000.0)
    normal_child = ProcessRecord(pid=200, name="powershell.exe", ppid=100, create_time=1050.0)
    reused_child = ProcessRecord(pid=300, name="cmd.exe", ppid=400, create_time=900.0)
    newer_pid_holder = ProcessRecord(pid=400, name="notepad.exe", create_time=1500.0)

    records = [parent, normal_child, reused_child, newer_pid_holder]
    _resolve_parent_names(records)

    assert normal_child.parent_name == "winword.exe"
    assert reused_child.parent_name is None
    assert "parent_name_pid_reused" in reused_child.unavailable_fields


def test_process_collector_handles_access_denied_and_gone_process() -> None:
    gone = MagicMock()
    gone.pid = 999
    gone.name.side_effect = psutil.NoSuchProcess(999)

    restricted = MagicMock()
    restricted.pid = 500
    restricted.name.return_value = "protected.exe"
    restricted.ppid.return_value = 4
    restricted.exe.side_effect = psutil.AccessDenied(500)
    restricted.cmdline.side_effect = psutil.AccessDenied(500)
    restricted.create_time.return_value = 1700000000.0
    restricted.username.side_effect = psutil.AccessDenied(500)
    restricted.status.return_value = "running"

    normal = MagicMock()
    normal.pid = 600
    normal.name.return_value = "app.exe"
    normal.ppid.return_value = 500
    normal.exe.return_value = r"C:\Program Files\App\app.exe"
    normal.cmdline.return_value = [r"C:\Program Files\App\app.exe", "--ok"]
    normal.create_time.return_value = 1700000010.0
    normal.username.return_value = r"HOST\user"
    normal.status.return_value = "running"

    collector = ProcessCollector(collect_signatures=False)
    with patch("winmon.collectors.process_collector.psutil.process_iter", return_value=[gone, restricted, normal]):
        result = collector.collect()

    assert len(result) == 2
    by_pid = {r.pid: r for r in result}
    assert set(by_pid[500].access_denied_fields) == {"cmdline", "exe_path", "username"}
    assert by_pid[600].parent_name == "protected.exe"
    assert by_pid[600].access_denied_fields == []


def test_static_providers_return_isolated_copies() -> None:
    p = ProcessRecord(pid=1, name="a.exe")
    s = ServiceRecord(name="SvcA")
    proc_list = StaticProcessProvider([p]).collect()
    svc_list = StaticServiceProvider([s]).collect()
    proc_list[0].name = "changed.exe"
    svc_list[0].name = "ChangedSvc"
    assert StaticProcessProvider([p]).collect()[0].name == "a.exe"
    assert StaticServiceProvider([s]).collect()[0].name == "SvcA"


def test_sddl_analysis_flags_broad_modify_rights_only() -> None:
    # Safe SDDL: Everyone has read/query only (GR/LC/RP), SYSTEM/Admins have GA
    safe_sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)"
    assert analyze_sddl_for_broad_rights(safe_sddl) == []

    # Risky SDDL: Authenticated Users has SERVICE_CHANGE_CONFIG (DC) and WRITE_DAC (WD)
    risky_sddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;DCWD;;;AU)"
    findings = analyze_sddl_for_broad_rights(risky_sddl)
    assert len(findings) == 1
    assert "Authenticated Users" in findings[0]
    assert "SERVICE_CHANGE_CONFIG" in findings[0]
    assert "WRITE_DAC" in findings[0]

    # Numeric access mask: Everyone with 0x000F01FF (SERVICE_ALL_ACCESS)
    numeric_sddl = "D:(A;;0x000F01FF;;;WD)"
    num_findings = analyze_sddl_for_broad_rights(numeric_sddl)
    assert len(num_findings) == 1
    assert "Everyone" in num_findings[0]
    assert "SERVICE_ALL_ACCESS" in num_findings[0]

    # Explicit Deny ACE preceding matching Allow ACE (real-world McAfee pattern)
    deny_before_allow_sddl = (
        "D:(D;OICI;DCSDWDWO;;;BU)(A;OICI;DCSDWDWO;;;BU)"
        "(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
    )
    assert analyze_sddl_for_broad_rights(deny_before_allow_sddl) == []

    assert "SERVICE_CHANGE_CONFIG" in evaluate_access_mask(0x0002)
    assert evaluate_access_mask(0x0001) == []


def test_signature_checker_cache_and_missing_file(tmp_path: Path) -> None:
    sample = tmp_path / "dummy.exe"
    sample.write_bytes(b"MZ-test")
    missing = tmp_path / "missing.exe"

    checker = SignatureChecker(enabled=True, max_cache_entries=10)
    checker.enabled = True  # force enabled regardless of host OS

    mock_res = SignatureResult("NotSigned", None)
    with patch.object(
        checker,
        "_run_powershell_batch",
        return_value={str(sample).lower(): mock_res},
    ) as mock_run:
        first = checker.check_many([str(sample), str(missing)])
        second = checker.check_many([str(sample)])

    assert first[str(missing).lower()].status == "FileNotFound"
    assert first[str(sample).lower()].status == "NotSigned"
    assert second[str(sample).lower()].status == "NotSigned"
    assert mock_run.call_count == 1  # second call served from cache
