"""Measure actual CPU, memory, and polling overhead of the monitoring agent."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from winmon.alerting import AlertManager
from winmon.baseline import BaselineManager
from winmon.collectors.process_collector import ProcessCollector, StaticProcessProvider
from winmon.collectors.service_collector import ServiceCollector, StaticServiceProvider
from winmon.config import load_agent_config, load_detection_rules, load_policy_config
from winmon.demo import build_synthetic_demo_datasets
from winmon.monitor import MonitoringSession


def measure(mode: str, cycles: int, interval: float, no_signatures: bool) -> dict:
    cfg = load_agent_config(root_dir=PROJECT_ROOT)
    policy = load_policy_config(cfg.paths.policies_file)
    rules = load_detection_rules(cfg.paths.rules_file)

    self_proc = psutil.Process()
    cpu_start = self_proc.cpu_times()
    rss_start_mb = self_proc.memory_info().rss / (1024 * 1024)
    wall_start = time.perf_counter()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        bl_mgr = BaselineManager(tmp_path / "baselines")
        alert_mgr = AlertManager(
            logs_dir=tmp_path / "logs",
            console_alerts=False,
            duplicate_suppression_window_seconds=300.0,
        )

        if mode == "synthetic":
            bp, cp, bs, cs = build_synthetic_demo_datasets()
            p_bl, _ = bl_mgr.save_process_baseline(bp, data_source="synthetic")
            s_bl, _ = bl_mgr.save_service_baseline(bs, data_source="synthetic")
            session = MonitoringSession(
                agent_config=cfg,
                policy_config=policy,
                rules=rules,
                process_provider=StaticProcessProvider(cp),
                service_provider=StaticServiceProvider(cs),
                baseline_manager=bl_mgr,
                alert_manager=alert_mgr,
                process_baseline=p_bl,
                service_baseline=s_bl,
                data_source="synthetic",
            )
        else:
            from winmon.signature import SignatureChecker

            sig = SignatureChecker(enabled=not no_signatures)
            session = MonitoringSession(
                agent_config=cfg,
                policy_config=policy,
                rules=rules,
                process_provider=ProcessCollector(sig, collect_signatures=not no_signatures),
                service_provider=ServiceCollector(sig, collect_signatures=not no_signatures),
                baseline_manager=bl_mgr,
                alert_manager=alert_mgr,
                data_source="live",
            )

        res = session.run(interval_seconds=interval, max_cycles=cycles)

    wall_elapsed = time.perf_counter() - wall_start
    cpu_end = self_proc.cpu_times()
    cpu_used = (cpu_end.user - cpu_start.user) + (cpu_end.system - cpu_start.system)
    rss_end_mb = self_proc.memory_info().rss / (1024 * 1024)

    return {
        "mode": mode,
        "cycles_completed": res.cycles_completed,
        "configured_interval_seconds": interval,
        "wall_time_seconds": round(wall_elapsed, 3),
        "avg_cycle_seconds": round(wall_elapsed / max(1, res.cycles_completed), 3),
        "cpu_time_seconds": round(cpu_used, 3),
        "cpu_pct_of_single_core": round((cpu_used / max(0.001, wall_elapsed)) * 100.0, 2),
        "rss_start_mb": round(rss_start_mb, 2),
        "rss_end_mb": round(rss_end_mb, 2),
        "rss_delta_mb": round(rss_end_mb - rss_start_mb, 2),
        "processes_observed": res.total_processes_observed,
        "services_observed": res.total_services_observed,
        "alerts_emitted": len(res.alerts),
        "duplicates_suppressed": res.suppressed_duplicate_count,
        "errors": res.errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark winmon CPU, memory, and cycle overhead.")
    parser.add_argument("--mode", choices=("synthetic", "live"), default="synthetic")
    parser.add_argument("--cycles", type=int, default=3)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--no-signatures", action="store_true")
    args = parser.parse_args()
    metrics = measure(args.mode, args.cycles, args.interval, args.no_signatures)
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
