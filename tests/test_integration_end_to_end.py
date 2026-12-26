"""End-to-end integration, alerting, reporting, CLI, and error-handling tests."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from unittest.mock import patch

from winmon.alerting import AlertManager
from winmon.baseline import BaselineManager
from winmon.cli import main as cli_main
from winmon.collectors.process_collector import StaticProcessProvider
from winmon.collectors.service_collector import StaticServiceProvider
from winmon.config import load_agent_config, load_detection_rules, load_policy_config
from winmon.demo import build_synthetic_demo_datasets, run_safe_demo
from winmon.models import EventClassification, Finding, Severity
from winmon.monitor import MonitoringSession
from winmon.reporting import generate_html_report, generate_json_report, generate_markdown_summary

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_end_to_end_demo_produces_all_artifacts_and_findings(tmp_path: Path) -> None:
    cfg = load_agent_config(root_dir=PROJECT_ROOT)
    policy = load_policy_config(cfg.paths.policies_file)
    rules = load_detection_rules(cfg.paths.rules_file)

    result, artifacts = run_safe_demo(cfg, policy, rules, output_dir=tmp_path / "demo", quiet=True)

    assert result.cycles_completed == 2
    assert result.suppressed_duplicate_count > 0  # 2nd cycle suppressed duplicates
    assert result.data_source == "synthetic"

    rule_ids = {a.rule_id for a in result.alerts}
    assert "PROC-LINEAGE-001" in rule_ids
    assert "PROC-AUTH-001" in rule_ids
    assert "PROC-NAME-001" in rule_ids
    assert "SVC-NEW-002" in rule_ids
    assert "SVC-MOD-001" in rule_ids
    assert "SVC-MOD-002" in rule_ids
    assert "SVC-MOD-003" in rule_ids
    assert "SVC-REM-001" in rule_ids
    assert "SVC-PERM-001" in rule_ids

    for key, path in artifacts.items():
        assert path.exists(), f"Missing demo artifact {key}: {path}"

    json_report = json.loads(artifacts["json_report"].read_text(encoding="utf-8"))
    assert json_report["data_source"] == "synthetic"
    assert json_report["summary"]["total_alerts"] == len(result.alerts)

    html_content = artifacts["html_report"].read_text(encoding="utf-8")
    assert "SYNTHETIC TEST DATA" in html_content
    assert "UnknownServiceXYZ" in html_content
    assert "PROC-LINEAGE-001" in html_content

    jsonl_lines = [
        json.loads(line)
        for line in artifacts["alerts_jsonl"].read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(jsonl_lines) == len(result.alerts)


def test_duplicate_suppression_and_unavailable_log_dir(tmp_path: Path) -> None:
    # Passing a regular file path as logs_dir simulates an inaccessible directory safely
    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("x", encoding="utf-8")

    mgr = AlertManager(
        logs_dir=blocker_file,
        duplicate_suppression_window_seconds=60.0,
        console_alerts=False,
    )
    assert mgr.file_logging_available is False
    assert len(mgr.log_errors) >= 1

    f = Finding(
        rule_id="PROC-AUTH-001",
        rule_name="Blacklist",
        severity=Severity.CRITICAL.value,
        category="Unauthorized Process",
        event_classification=EventClassification.POLICY_VIOLATION.value,
        reason="Test blacklist hit",
        recommended_action="Investigate",
        verification_status="Synthetic Test Data",
        timestamp="2026-12-26T00:00:00+00:00",
        process_name="bad.exe",
        pid=123,
        data_source="synthetic",
    )
    first = mgr.emit_findings([f])
    second = mgr.emit_findings([f])
    assert len(first) == 1
    assert len(second) == 0
    assert mgr.suppressed_count == 1
    mgr.close()


def test_monitoring_graceful_stop_and_exception_resilience(tmp_path: Path) -> None:
    cfg = load_agent_config(root_dir=PROJECT_ROOT)
    policy = load_policy_config(cfg.paths.policies_file)
    rules = load_detection_rules(cfg.paths.rules_file)

    class FailingProvider:
        def collect(self):
            raise RuntimeError("Simulated collector failure")

    bl_mgr = BaselineManager(tmp_path / "baselines")
    alert_mgr = AlertManager(logs_dir=tmp_path / "logs", console_alerts=False)
    session = MonitoringSession(
        agent_config=cfg,
        policy_config=policy,
        rules=rules,
        process_provider=FailingProvider(),
        service_provider=StaticServiceProvider([]),
        baseline_manager=bl_mgr,
        alert_manager=alert_mgr,
        data_source="synthetic",
    )

    stopper = threading.Timer(0.15, session.request_stop)
    stopper.start()
    start = time.monotonic()
    res = session.run(interval_seconds=0.05, duration_seconds=5.0)
    elapsed = time.monotonic() - start
    stopper.cancel()

    assert elapsed < 2.0
    assert res.stopped_reason == "stop_requested"
    assert res.cycles_completed >= 1
    assert any("Simulated collector failure" in e for e in res.errors)
    assert any("Process baseline" in w for w in res.baseline_warnings)

    md = generate_markdown_summary(res)
    assert "Monitoring Summary" in md
    jpath = generate_json_report(res, tmp_path / "r.json")
    hpath = generate_html_report(res, tmp_path / "r.html")
    assert jpath.exists() and hpath.exists()


def test_cli_demo_and_init_baseline_refuses_silent_overwrite(tmp_path: Path) -> None:
    # CLI demo runs cleanly in isolated folder
    rc = cli_main(["demo", "--output-dir", str(tmp_path / "cli_demo"), "--quiet"])
    assert rc == 0
    assert (tmp_path / "cli_demo" / "reports" / "demo_report.html").exists()

    # init-baseline refuses to overwrite existing baseline without --update
    cfg_path = tmp_path / "agent_config.json"
    bl_dir = tmp_path / "baselines"
    bl_dir.mkdir()
    bp, _, bs, _ = build_synthetic_demo_datasets()
    mgr = BaselineManager(bl_dir)
    mgr.save_process_baseline(bp, data_source="synthetic")
    mgr.save_service_baseline(bs, data_source="synthetic")

    cfg_data = json.loads((PROJECT_ROOT / "config" / "agent_config.json").read_text(encoding="utf-8"))
    cfg_data["paths"] = {
        "baselines_dir": str(bl_dir),
        "snapshots_dir": str(tmp_path / "snapshots"),
        "logs_dir": str(tmp_path / "logs"),
        "reports_dir": str(tmp_path / "reports"),
        "policies_file": str(PROJECT_ROOT / "config" / "policies.json"),
        "rules_file": str(PROJECT_ROOT / "config" / "rules.json"),
    }
    cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")

    rc_refuse = cli_main(["--config", str(cfg_path), "init-baseline", "--no-signatures"])
    assert rc_refuse == 2

    with patch("winmon.cli.ProcessCollector") as mock_pc, patch("winmon.cli.ServiceCollector") as mock_sc:
        mock_pc.return_value = StaticProcessProvider(bp)
        mock_sc.return_value = StaticServiceProvider(bs)
        rc_update = cli_main(["--config", str(cfg_path), "init-baseline", "--update", "--no-signatures"])
    assert rc_update == 0


def test_cli_invalid_config_returns_nonzero(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text("{not valid json", encoding="utf-8")
    rc = cli_main(["--config", str(bad_cfg), "demo", "--quiet"])
    assert rc == 1
