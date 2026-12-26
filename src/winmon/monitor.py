"""Near-real-time read-only polling monitoring orchestrator (Module H)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from winmon.alerting import AlertManager
from winmon.analysis.authorization import AuthorizationAnalyzer
from winmon.analysis.process_tree import ProcessTreeAnalyzer
from winmon.analysis.service_auditor import ServiceAuditor
from winmon.baseline import BaselineManager
from winmon.change_detector import compare_processes, compare_services
from winmon.config import AgentConfig, PolicyConfig
from winmon.models import (
    Alert,
    Baseline,
    DetectionRule,
    DiffResult,
    ProcessRecord,
    ServiceRecord,
)
from winmon.rules_engine import DetectionRulesEngine
from winmon.utils import utc_now_iso


@dataclass
class SessionResult:
    """Consolidated telemetry and detection summary for a monitoring session."""

    session_id: str
    started_at: str
    ended_at: str
    monitoring_mode: str
    polling_interval_seconds: float
    cycles_completed: int
    stopped_reason: str
    data_source: str
    total_processes_observed: int
    total_services_observed: int
    peak_processes_per_cycle: int
    peak_services_per_cycle: int
    process_diff: DiffResult | None
    service_diff: DiffResult | None
    alerts: list[Alert]
    suppressed_duplicate_count: int
    process_tree_summary: dict[str, Any]
    baseline_warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    alerts_log_path: str | None = None
    text_log_path: str | None = None
    last_processes: list[ProcessRecord] = field(default_factory=list)
    last_services: list[ServiceRecord] = field(default_factory=list)


class MonitoringSession:
    """Coordinates read-only polling cycles, analysis, rules, and alerting safely."""

    def __init__(
        self,
        agent_config: AgentConfig,
        policy_config: PolicyConfig,
        rules: list[DetectionRule],
        process_provider: Any | None = None,
        service_provider: Any | None = None,
        baseline_manager: BaselineManager | None = None,
        alert_manager: AlertManager | None = None,
        process_baseline: Baseline | None = None,
        service_baseline: Baseline | None = None,
        data_source: str = "live",
    ) -> None:
        self.agent_config = agent_config
        self.policy_config = policy_config
        self.process_provider = process_provider
        self.service_provider = service_provider
        self.baseline_manager = baseline_manager or BaselineManager(
            agent_config.paths.baselines_dir
        )
        self.alert_manager = alert_manager or AlertManager(
            logs_dir=agent_config.paths.logs_dir,
            log_level=agent_config.log_level,
            duplicate_suppression_window_seconds=agent_config.duplicate_suppression_window_seconds,
            console_alerts=agent_config.console_alerts,
            highlight_severities=agent_config.highlight_severities,
            min_console_severity=agent_config.min_console_severity,
        )
        self.data_source = data_source
        self.session_id = datetime.now(timezone.utc).strftime("MON-%Y%m%dT%H%M%SZ")
        self._stop_event = threading.Event()

        self.tree_analyzer = ProcessTreeAnalyzer(policy_config)
        self.auth_analyzer = AuthorizationAnalyzer(policy_config)
        self.service_auditor = ServiceAuditor(policy_config)
        self.rules_engine = DetectionRulesEngine(rules)

        self.baseline_warnings: list[str] = []
        if process_baseline is None and process_provider is not None:
            loaded_p, err_p = self.baseline_manager.try_load("process")
            self.process_baseline = loaded_p
            if err_p:
                self.baseline_warnings.append(f"Process baseline: {err_p}")
        else:
            self.process_baseline = process_baseline

        if service_baseline is None and service_provider is not None:
            loaded_s, err_s = self.baseline_manager.try_load("service")
            self.service_baseline = loaded_s
            if err_s:
                self.baseline_warnings.append(f"Service baseline: {err_s}")
        else:
            self.service_baseline = service_baseline

    def request_stop(self) -> None:
        """Signal the monitoring loop to terminate cleanly after the current step."""
        self._stop_event.set()

    def run(
        self,
        interval_seconds: float | None = None,
        duration_seconds: float | None = None,
        max_cycles: int | None = None,
        close_alert_manager: bool = True,
    ) -> SessionResult:
        """Execute one or more polling cycles with graceful shutdown and error handling."""
        interval = (
            float(interval_seconds)
            if interval_seconds is not None
            else self.agent_config.polling_interval_seconds
        )
        if interval <= 0:
            raise ValueError("interval_seconds must be > 0.")

        started_at = utc_now_iso()
        start_mono = time.monotonic()
        cycles = 0
        stopped_reason = "completed"

        seen_process_keys: set[str] = set()
        seen_service_keys: set[str] = set()
        peak_procs = 0
        peak_svcs = 0
        last_proc_diff: DiffResult | None = None
        last_svc_diff: DiffResult | None = None
        last_tree_summary: dict[str, Any] = {}
        last_procs: list[ProcessRecord] = []
        last_svcs: list[ServiceRecord] = []
        errors: list[str] = []

        self.alert_manager.log_info(
            f"Session {self.session_id} started (mode={self.agent_config.monitoring_mode}, "
            f"interval={interval}s, duration={duration_seconds}s, source={self.data_source})"
        )
        for warning in self.baseline_warnings:
            self.alert_manager.log_warning(warning)

        base_proc_keys = self.baseline_manager.process_keys(self.process_baseline)

        try:
            while not self._stop_event.is_set():
                cycle_ts = utc_now_iso()
                lineage_events = []
                auth_assessments = []
                service_assessments = []
                proc_diff = None
                svc_diff = None

                try:
                    if self.process_provider is not None:
                        procs = self.process_provider.collect()
                        last_procs = procs
                        peak_procs = max(peak_procs, len(procs))
                        seen_process_keys.update(p.instance_key for p in procs)
                        tree, lineage_events = self.tree_analyzer.analyze(procs)
                        last_tree_summary = tree.to_summary_dict()
                        auth_assessments = self.auth_analyzer.assess_all(
                            procs, baseline_keys=base_proc_keys
                        )
                        proc_diff = compare_processes(
                            self.process_baseline, procs, timestamp=cycle_ts
                        )
                        last_proc_diff = proc_diff

                    if self.service_provider is not None:
                        svcs = self.service_provider.collect()
                        last_svcs = svcs
                        peak_svcs = max(peak_svcs, len(svcs))
                        seen_service_keys.update(s.stable_key for s in svcs)
                        service_assessments = self.service_auditor.audit_all(svcs)
                        svc_diff = compare_services(
                            self.service_baseline, svcs, timestamp=cycle_ts
                        )
                        last_svc_diff = svc_diff

                    findings = self.rules_engine.evaluate(
                        lineage_events=lineage_events,
                        auth_assessments=auth_assessments,
                        service_assessments=service_assessments,
                        process_diff=proc_diff,
                        service_diff=svc_diff,
                        timestamp=cycle_ts,
                    )
                    self.alert_manager.emit_findings(findings)
                except Exception as exc:
                    err_msg = f"Cycle {cycles + 1} error: {type(exc).__name__}: {exc}"
                    errors.append(err_msg)
                    self.alert_manager.log_error(err_msg)

                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    stopped_reason = "max_cycles_reached"
                    break

                elapsed = time.monotonic() - start_mono
                if duration_seconds is not None and elapsed >= duration_seconds:
                    stopped_reason = "duration_reached"
                    break

                wait_time = interval
                if duration_seconds is not None:
                    remaining = duration_seconds - elapsed
                    if remaining <= 0:
                        stopped_reason = "duration_reached"
                        break
                    wait_time = min(interval, remaining)

                if self._stop_event.wait(timeout=wait_time):
                    stopped_reason = "stop_requested"
                    break
        except KeyboardInterrupt:
            stopped_reason = "interrupted_by_user"
            self.alert_manager.log_warning(
                f"Session {self.session_id} interrupted by user (Ctrl+C); shutting down gracefully."
            )
        finally:
            ended_at = utc_now_iso()
            self.alert_manager.log_info(
                f"Session {self.session_id} ended (reason={stopped_reason}, "
                f"cycles={cycles}, alerts={len(self.alert_manager.alerts)}, "
                f"suppressed={self.alert_manager.suppressed_count})"
            )
            errors.extend(self.alert_manager.log_errors)
            alerts_path = (
                str(self.alert_manager.alerts_path)
                if self.alert_manager.file_logging_available
                else None
            )
            text_log_path = (
                str(self.alert_manager.text_log_path)
                if self.alert_manager.file_logging_available
                else None
            )
            if close_alert_manager:
                self.alert_manager.close()

        return SessionResult(
            session_id=self.session_id,
            started_at=started_at,
            ended_at=ended_at,
            monitoring_mode=self.agent_config.monitoring_mode,
            polling_interval_seconds=interval,
            cycles_completed=cycles,
            stopped_reason=stopped_reason,
            data_source=self.data_source,
            total_processes_observed=len(seen_process_keys),
            total_services_observed=len(seen_service_keys),
            peak_processes_per_cycle=peak_procs,
            peak_services_per_cycle=peak_svcs,
            process_diff=last_proc_diff,
            service_diff=last_svc_diff,
            alerts=list(self.alert_manager.alerts),
            suppressed_duplicate_count=self.alert_manager.suppressed_count,
            process_tree_summary=last_tree_summary,
            baseline_warnings=self.baseline_warnings,
            errors=errors,
            alerts_log_path=alerts_path,
            text_log_path=text_log_path,
            last_processes=last_procs,
            last_services=last_svcs,
        )
