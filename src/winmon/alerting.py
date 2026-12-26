"""Structured alert generation, deduplication, console output, and persistent logging (Module I)."""

from __future__ import annotations

import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from winmon.models import Alert, Finding, Severity
from winmon.utils import append_jsonl_line

_ANSI_RESET = "\033[0m"
_ANSI_COLORS = {
    Severity.CRITICAL.value: "\033[1;91m",  # bold bright red
    Severity.HIGH.value: "\033[91m",        # red
    Severity.MEDIUM.value: "\033[93m",      # yellow
    Severity.LOW.value: "\033[96m",         # cyan
    Severity.INFORMATIONAL.value: "\033[37m",  # light gray
}


class AlertManager:
    """Builds deduplicated alerts and emits them to console, JSONL, and text logs."""

    def __init__(
        self,
        logs_dir: Path,
        log_level: str = "INFO",
        duplicate_suppression_window_seconds: float = 300.0,
        console_alerts: bool = True,
        highlight_severities: Iterable[str] = ("High", "Critical"),
        min_console_severity: str = "Informational",
        alerts_filename: str = "alerts.jsonl",
        text_log_filename: str = "agent.log",
        session_tag: str | None = None,
    ) -> None:
        self.logs_dir = Path(logs_dir)
        self.alerts_path = self.logs_dir / alerts_filename
        self.text_log_path = self.logs_dir / text_log_filename
        self.suppression_window = max(0.0, float(duplicate_suppression_window_seconds))
        self.console_alerts = console_alerts
        self.highlight_severities = {Severity.from_str(s).value for s in highlight_severities}
        self.min_console_rank = Severity.from_str(min_console_severity).rank
        self.session_tag = session_tag or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        self.alerts: list[Alert] = []
        self.suppressed_count: int = 0
        self.log_errors: list[str] = []
        self.file_logging_available: bool = False
        self._event_counter: int = 0
        self._last_seen: dict[str, float] = {}

        self.logger = logging.getLogger(f"winmon.alerting.{id(self)}")
        self.logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
        self.logger.propagate = False
        self._file_handler: logging.FileHandler | None = None
        self._setup_file_logging()

    def _setup_file_logging(self) -> None:
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(self.text_log_path, encoding="utf-8")
            handler.setFormatter(
                logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s")
            )
            self.logger.addHandler(handler)
            self._file_handler = handler
            self.file_logging_available = True
        except OSError as exc:
            self.file_logging_available = False
            msg = f"File logging unavailable at '{self.logs_dir}': {exc}"
            self.log_errors.append(msg)
            print(f"[WARN] {msg}", file=sys.stderr)

    def log_info(self, message: str) -> None:
        if self.file_logging_available:
            self.logger.info(message)

    def log_warning(self, message: str) -> None:
        if self.file_logging_available:
            self.logger.warning(message)

    def log_error(self, message: str) -> None:
        if self.file_logging_available:
            self.logger.error(message)

    def _next_event_id(self) -> str:
        self._event_counter += 1
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"EVT-{date_part}-{self._event_counter:05d}"

    def _is_duplicate(self, finding: Finding, now_monotonic: float) -> bool:
        if self.suppression_window <= 0:
            return False
        key = finding.dedup_key()
        last = self._last_seen.get(key)
        if last is not None and (now_monotonic - last) < self.suppression_window:
            return True
        self._last_seen[key] = now_monotonic
        return False

    def emit_findings(self, findings: Iterable[Finding]) -> list[Alert]:
        """Process findings through dedup suppression and emit resulting alerts."""
        emitted: list[Alert] = []
        now_mono = time.monotonic()

        for finding in findings:
            if self._is_duplicate(finding, now_mono):
                self.suppressed_count += 1
                continue

            alert = Alert.from_finding(finding, event_id=self._next_event_id())
            self.alerts.append(alert)
            emitted.append(alert)
            self._persist_alert(alert)
            if self.console_alerts:
                self._print_console_alert(alert)

        return emitted

    def _persist_alert(self, alert: Alert) -> None:
        target = alert.service_name or alert.process_name or "unknown"
        summary = (
            f"[{alert.severity}] {alert.event_id} {alert.rule_id} "
            f"({alert.category}) target={target} | {alert.reason}"
        )
        if self.file_logging_available:
            try:
                append_jsonl_line(self.alerts_path, alert.to_dict())
            except OSError as exc:
                msg = f"Failed writing JSONL alert to '{self.alerts_path}': {exc}"
                if msg not in self.log_errors:
                    self.log_errors.append(msg)
                    print(f"[WARN] {msg}", file=sys.stderr)
            level = (
                logging.CRITICAL
                if alert.severity == Severity.CRITICAL.value
                else logging.ERROR
                if alert.severity == Severity.HIGH.value
                else logging.WARNING
                if alert.severity == Severity.MEDIUM.value
                else logging.INFO
            )
            self.logger.log(level, summary)

    def _print_console_alert(self, alert: Alert) -> None:
        if Severity.from_str(alert.severity).rank < self.min_console_rank:
            return
        target = (
            f"service={alert.service_name}"
            if alert.service_name
            else f"proc={alert.process_name} (pid={alert.pid})"
        )
        prefix = f"[{alert.severity.upper()}]"
        if alert.severity in self.highlight_severities:
            prefix = f"*** {prefix} ***"
        line = f"{alert.timestamp} {prefix} {alert.rule_id} | {target} | {alert.reason}"
        use_color = sys.stdout.isatty() and alert.severity in self.highlight_severities
        if use_color:
            color = _ANSI_COLORS.get(alert.severity, "")
            print(f"{color}{line}{_ANSI_RESET}")
        else:
            print(line)

    def close(self) -> None:
        """Close file handlers cleanly."""
        if self._file_handler is not None:
            try:
                self._file_handler.flush()
                self._file_handler.close()
            finally:
                self.logger.removeHandler(self._file_handler)
                self._file_handler = None
