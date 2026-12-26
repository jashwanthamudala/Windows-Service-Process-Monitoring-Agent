"""Reproducible safe synthetic demonstration workflow (no OS modifications)."""

from __future__ import annotations

import copy
from pathlib import Path

from winmon.alerting import AlertManager
from winmon.baseline import BaselineManager
from winmon.collectors.process_collector import StaticProcessProvider
from winmon.collectors.service_collector import StaticServiceProvider
from winmon.config import AgentConfig, PolicyConfig
from winmon.models import DetectionRule, ProcessRecord, ServiceRecord
from winmon.monitor import MonitoringSession, SessionResult
from winmon.reporting import (
    generate_html_report,
    generate_json_report,
    generate_markdown_summary,
)
from winmon.utils import utc_now_iso


def build_synthetic_demo_datasets() -> tuple[
    list[ProcessRecord],
    list[ProcessRecord],
    list[ServiceRecord],
    list[ServiceRecord],
]:
    """Return `(baseline_procs, current_procs, baseline_svcs, current_svcs)` synthetic fixtures."""
    ts = utc_now_iso()

    baseline_procs = [
        ProcessRecord(
            pid=4,
            name="System",
            ppid=0,
            create_time=1700000000.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=800,
            name="services.exe",
            ppid=4,
            parent_name="System",
            exe_path=r"C:\Windows\System32\services.exe",
            create_time=1700000010.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=900,
            name="svchost.exe",
            ppid=800,
            parent_name="services.exe",
            exe_path=r"C:\Windows\System32\svchost.exe",
            create_time=1700000015.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=1200,
            name="explorer.exe",
            ppid=700,
            exe_path=r"C:\Windows\explorer.exe",
            create_time=1700000020.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
    ]

    current_procs = list(baseline_procs) + [
        ProcessRecord(
            pid=2100,
            name="winword.exe",
            ppid=1200,
            parent_name="explorer.exe",
            exe_path=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            create_time=1700000100.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=2150,
            name="powershell.exe",
            ppid=2100,
            parent_name="winword.exe",
            exe_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            cmdline="powershell.exe -NoProfile -Command Write-Output 'synthetic-demo'",
            create_time=1700000105.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=2200,
            name="excel.exe",
            ppid=1200,
            parent_name="explorer.exe",
            exe_path=r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
            create_time=1700000110.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=2250,
            name="cmd.exe",
            ppid=2200,
            parent_name="excel.exe",
            exe_path=r"C:\Windows\System32\cmd.exe",
            cmdline="cmd.exe /c echo synthetic-demo",
            create_time=1700000112.0,
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=2300,
            name="invoice.pdf.exe",
            ppid=1200,
            parent_name="explorer.exe",
            exe_path=r"C:\Users\Public\invoice.pdf.exe",
            cmdline=r"C:\Users\Public\invoice.pdf.exe",
            create_time=1700000120.0,
            signature_status="NotSigned",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ProcessRecord(
            pid=2400,
            name="demo_blocked.exe",
            ppid=1200,
            parent_name="explorer.exe",
            exe_path=r"C:\Windows\Temp\demo_blocked.exe",
            create_time=1700000125.0,
            signature_status="NotSigned",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
    ]

    baseline_svcs = [
        ServiceRecord(
            name="Spooler",
            display_name="Print Spooler",
            status="running",
            startup_type="auto",
            binary_path=r"C:\Windows\System32\spoolsv.exe",
            executable_path=r"C:\Windows\System32\spoolsv.exe",
            account="LocalSystem",
            service_type="own_process",
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ServiceRecord(
            name="SampleAppSvc",
            display_name="Sample Application Service",
            status="stopped",
            startup_type="manual",
            binary_path=r"C:\Program Files\SampleApp\app.exe",
            executable_path=r"C:\Program Files\SampleApp\app.exe",
            account="LocalSystem",
            service_type="own_process",
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ServiceRecord(
            name="LegacyUpdaterSvc",
            display_name="Legacy Updater Service",
            status="stopped",
            startup_type="manual",
            binary_path=r"C:\Program Files\Legacy\updater.exe",
            executable_path=r"C:\Program Files\Legacy\updater.exe",
            account="LocalSystem",
            service_type="own_process",
            signature_status="Valid",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
    ]

    current_svcs = [
        baseline_svcs[0],  # unchanged legitimate service
        ServiceRecord(
            name="SampleAppSvc",
            display_name="Sample Application Service",
            status="running",
            startup_type="auto",
            binary_path=r"C:\Users\Public\sample_hijack.exe",
            executable_path=r"C:\Users\Public\sample_hijack.exe",
            account=r"DEMOHOST\CustomAccount",
            service_type="own_process",
            signature_status="NotSigned",
            security_findings=["Everyone: SERVICE_CHANGE_CONFIG, WRITE_DAC"],
            security_descriptor_sddl="D:(A;;DCWD;;;WD)",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
        ServiceRecord(
            name="UnknownServiceXYZ",
            display_name="Unknown Demo Persistence Service",
            status="running",
            startup_type="auto",
            binary_path=r"C:\Windows\Temp\unknown_svc.exe",
            executable_path=r"C:\Windows\Temp\unknown_svc.exe",
            account="LocalSystem",
            service_type="own_process",
            signature_status="NotSigned",
            collection_timestamp=ts,
            data_source="synthetic",
        ),
    ]

    return baseline_procs, current_procs, baseline_svcs, current_svcs


def run_safe_demo(
    agent_config: AgentConfig,
    policy_config: PolicyConfig,
    rules: list[DetectionRule],
    output_dir: Path | None = None,
    quiet: bool = False,
) -> tuple[SessionResult, dict[str, Path]]:
    """Run an isolated 2-cycle synthetic demo and export logs & reports."""
    demo_root = Path(output_dir) if output_dir else (agent_config.root_dir / "data" / "demo")
    baselines_dir = demo_root / "baselines"
    logs_dir = demo_root / "logs"
    reports_dir = demo_root / "reports"

    demo_policy = copy.deepcopy(policy_config)
    if "demo_blocked.exe" not in [p.lower() for p in demo_policy.process_blacklist]:
        demo_policy.process_blacklist.append("demo_blocked.exe")

    base_procs, curr_procs, base_svcs, curr_svcs = build_synthetic_demo_datasets()
    bl_mgr = BaselineManager(baselines_dir)
    proc_bl, proc_bl_path = bl_mgr.save_process_baseline(
        base_procs, data_source="synthetic", notes="Synthetic demo initial process baseline"
    )
    svc_bl, svc_bl_path = bl_mgr.save_service_baseline(
        base_svcs, data_source="synthetic", notes="Synthetic demo initial service baseline"
    )

    alert_mgr = AlertManager(
        logs_dir=logs_dir,
        log_level=agent_config.log_level,
        duplicate_suppression_window_seconds=300.0,
        console_alerts=not quiet,
        highlight_severities=agent_config.highlight_severities,
        min_console_severity="Medium",
        alerts_filename="demo_alerts.jsonl",
        text_log_filename="demo_agent.log",
    )

    session = MonitoringSession(
        agent_config=agent_config,
        policy_config=demo_policy,
        rules=rules,
        process_provider=StaticProcessProvider(curr_procs),
        service_provider=StaticServiceProvider(curr_svcs),
        baseline_manager=bl_mgr,
        alert_manager=alert_mgr,
        process_baseline=proc_bl,
        service_baseline=svc_bl,
        data_source="synthetic",
    )
    # Two fast cycles verify duplicate suppression in action
    result = session.run(interval_seconds=0.05, max_cycles=2)

    json_path = generate_json_report(result, reports_dir / "demo_report.json")
    html_path = generate_html_report(result, reports_dir / "demo_report.html")
    md_path = reports_dir / "demo_summary.md"
    generate_markdown_summary(result, output_path=md_path)

    artifacts = {
        "process_baseline": proc_bl_path,
        "service_baseline": svc_bl_path,
        "alerts_jsonl": logs_dir / "demo_alerts.jsonl",
        "text_log": logs_dir / "demo_agent.log",
        "json_report": json_path,
        "html_report": html_path,
        "markdown_summary": md_path,
    }
    return result, artifacts
