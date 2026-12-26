"""Command-line interface for the Windows Service & Process Monitoring Agent (Module K)."""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from winmon.baseline import BaselineError, BaselineManager
from winmon.collectors.process_collector import ProcessCollector
from winmon.collectors.service_collector import ServiceCollector
from winmon.config import load_agent_config, load_detection_rules, load_policy_config
from winmon.demo import run_safe_demo
from winmon.models import Snapshot
from winmon.monitor import MonitoringSession
from winmon.reporting import (
    generate_html_report,
    generate_json_report,
    generate_markdown_summary,
)
from winmon.signature import SignatureChecker
from winmon.utils import get_host_summary, utc_now_iso, write_json_atomic


def _timestamp_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _make_signature_checker(agent_cfg, no_signatures: bool) -> SignatureChecker:
    return SignatureChecker(
        enabled=agent_cfg.collect_signatures and not no_signatures,
        timeout_seconds=agent_cfg.signature_timeout_seconds,
        max_cache_entries=agent_cfg.signature_cache_max_entries,
    )


def _cmd_init_baseline(args: argparse.Namespace) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    sig_checker = _make_signature_checker(cfg, args.no_signatures)
    bl_mgr = BaselineManager(cfg.paths.baselines_dir)

    targets = ["process", "service"] if args.target == "both" else [args.target]
    for kind in targets:
        target_path = bl_mgr.path_for(kind)
        if target_path.exists() and not args.update:
            print(
                f"[REFUSED] Existing {kind} baseline found at {target_path}. "
                "Pass --update to explicitly replace it after verifying system state.",
                file=sys.stderr,
            )
            return 2

    if "process" in targets:
        procs = ProcessCollector(
            signature_checker=sig_checker,
            collect_signatures=sig_checker.enabled,
        ).collect()
        bl, path = bl_mgr.save_process_baseline(
            procs, data_source="live", notes=args.notes or "Explicit user-initialized baseline"
        )
        print(f"[OK] Saved process baseline ({bl.record_count} unique entries) -> {path}")

    if "service" in targets:
        svcs = ServiceCollector(
            signature_checker=sig_checker,
            collect_signatures=sig_checker.enabled,
            collect_security_descriptors=cfg.collect_service_security_descriptors,
        ).collect()
        bl, path = bl_mgr.save_service_baseline(
            svcs, data_source="live", notes=args.notes or "Explicit user-initialized baseline"
        )
        print(f"[OK] Saved service baseline ({bl.record_count} services) -> {path}")
    return 0


def _cmd_snapshot_processes(args: argparse.Namespace) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    sig_checker = _make_signature_checker(cfg, args.no_signatures)
    procs = ProcessCollector(
        signature_checker=sig_checker, collect_signatures=sig_checker.enabled
    ).collect()
    snap = Snapshot(
        schema_version="1.0",
        kind="process",
        created_at=utc_now_iso(),
        host_summary=get_host_summary(),
        data_source="live",
        records=[p.to_dict() for p in procs],
        metadata={"access_denied_count": sum(1 for p in procs if p.access_denied_fields)},
    )
    out = Path(args.output) if args.output else (cfg.paths.snapshots_dir / f"processes_{_timestamp_slug()}.json")
    write_json_atomic(out, snap.to_dict())
    print(f"[OK] Collected {len(procs)} processes -> {out}")
    return 0


def _cmd_snapshot_services(args: argparse.Namespace) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    sig_checker = _make_signature_checker(cfg, args.no_signatures)
    svcs = ServiceCollector(
        signature_checker=sig_checker,
        collect_signatures=sig_checker.enabled,
        collect_security_descriptors=cfg.collect_service_security_descriptors,
    ).collect()
    snap = Snapshot(
        schema_version="1.0",
        kind="service",
        created_at=utc_now_iso(),
        host_summary=get_host_summary(),
        data_source="live",
        records=[s.to_dict() for s in svcs],
        metadata={"access_denied_count": sum(1 for s in svcs if s.access_denied_fields)},
    )
    out = Path(args.output) if args.output else (cfg.paths.snapshots_dir / f"services_{_timestamp_slug()}.json")
    write_json_atomic(out, snap.to_dict())
    print(f"[OK] Collected {len(svcs)} services -> {out}")
    return 0


def _run_session_and_report(
    args: argparse.Namespace,
    collect_procs: bool,
    collect_svcs: bool,
    max_cycles: int | None,
    duration: float | None,
    interval: float | None,
    report_prefix: str,
) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    policy = load_policy_config(cfg.paths.policies_file)
    rules = load_detection_rules(cfg.paths.rules_file)
    sig_checker = _make_signature_checker(cfg, args.no_signatures)

    proc_provider = (
        ProcessCollector(signature_checker=sig_checker, collect_signatures=sig_checker.enabled)
        if collect_procs
        else None
    )
    svc_provider = (
        ServiceCollector(
            signature_checker=sig_checker,
            collect_signatures=sig_checker.enabled,
            collect_security_descriptors=cfg.collect_service_security_descriptors,
        )
        if collect_svcs
        else None
    )

    session = MonitoringSession(
        agent_config=cfg,
        policy_config=policy,
        rules=rules,
        process_provider=proc_provider,
        service_provider=svc_provider,
        data_source="live",
    )
    result = session.run(
        interval_seconds=interval,
        duration_seconds=duration,
        max_cycles=max_cycles,
    )

    slug = _timestamp_slug()
    json_out = generate_json_report(result, cfg.paths.reports_dir / f"{report_prefix}_{slug}.json")
    html_out = generate_html_report(result, cfg.paths.reports_dir / f"{report_prefix}_{slug}.html")
    md_out = cfg.paths.reports_dir / f"{report_prefix}_{slug}.md"
    generate_markdown_summary(result, output_path=md_out)

    print(
        f"[OK] Session {result.session_id} finished ({result.stopped_reason}): "
        f"{len(result.alerts)} alerts, {result.suppressed_duplicate_count} suppressed."
    )
    print(f"     JSON report : {json_out}")
    print(f"     HTML report : {html_out}")
    print(f"     Summary MD  : {md_out}")
    return 0


def _cmd_audit_services(args: argparse.Namespace) -> int:
    return _run_session_and_report(
        args,
        collect_procs=False,
        collect_svcs=True,
        max_cycles=1,
        duration=None,
        interval=1.0,
        report_prefix="service_audit",
    )


def _cmd_detect_processes(args: argparse.Namespace) -> int:
    return _run_session_and_report(
        args,
        collect_procs=True,
        collect_svcs=False,
        max_cycles=1,
        duration=None,
        interval=1.0,
        report_prefix="process_detection",
    )


def _cmd_monitor(args: argparse.Namespace) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    duration = args.duration if args.duration is not None else cfg.max_duration_seconds
    return _run_session_and_report(
        args,
        collect_procs=True,
        collect_svcs=True,
        max_cycles=args.max_cycles,
        duration=duration,
        interval=args.interval,
        report_prefix="monitoring_report",
    )


def _cmd_report(args: argparse.Namespace) -> int:
    return _run_session_and_report(
        args,
        collect_procs=True,
        collect_svcs=True,
        max_cycles=1,
        duration=None,
        interval=1.0,
        report_prefix="consolidated_report",
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    cfg = load_agent_config(Path(args.config) if args.config else None)
    policy = load_policy_config(cfg.paths.policies_file)
    rules = load_detection_rules(cfg.paths.rules_file)
    out_dir = Path(args.output_dir) if args.output_dir else None
    result, artifacts = run_safe_demo(cfg, policy, rules, output_dir=out_dir, quiet=args.quiet)
    print(
        f"[OK] Safe synthetic demo complete: {len(result.alerts)} alerts emitted, "
        f"{result.suppressed_duplicate_count} duplicates suppressed across {result.cycles_completed} cycles."
    )
    for label, path in artifacts.items():
        print(f"     {label:<17}: {path}")
    return 0


def _cmd_test(_args: argparse.Namespace) -> int:
    proc = subprocess.run([sys.executable, "-m", "pytest"], check=False)
    return int(proc.returncode)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="winmon",
        description=(
            "Windows Service & Process Monitoring Agent (read-only defensive Blue Team toolkit). "
            "Never terminates, modifies, or deletes processes, services, or system settings."
        ),
    )
    parser.add_argument(
        "--config",
        help="Optional path to custom agent_config.json",
        default=None,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bl = sub.add_parser("init-baseline", help="Explicitly create or update process/service baseline.")
    p_bl.add_argument("--target", choices=("process", "service", "both"), default="both")
    p_bl.add_argument("--update", action="store_true", help="Allow replacing an existing baseline.")
    p_bl.add_argument("--notes", default="", help="Optional baseline note.")
    p_bl.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_bl.set_defaults(func=_cmd_init_baseline)

    p_sp = sub.add_parser("snapshot-processes", help="Collect a read-only active process snapshot.")
    p_sp.add_argument("--output", default=None, help="Output JSON path.")
    p_sp.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_sp.set_defaults(func=_cmd_snapshot_processes)

    p_ss = sub.add_parser("snapshot-services", help="Collect a read-only Windows service snapshot.")
    p_ss.add_argument("--output", default=None, help="Output JSON path.")
    p_ss.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_ss.set_defaults(func=_cmd_snapshot_services)

    p_as = sub.add_parser("audit-services", help="Audit Windows services against baseline and rules.")
    p_as.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_as.set_defaults(func=_cmd_audit_services)

    p_dp = sub.add_parser("detect-processes", help="Run lineage & authorization detection on live processes.")
    p_dp.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_dp.set_defaults(func=_cmd_detect_processes)

    p_mon = sub.add_parser("monitor", help="Start near-real-time read-only polling monitoring session.")
    p_mon.add_argument("--interval", type=float, default=None, help="Polling interval in seconds.")
    p_mon.add_argument("--duration", type=float, default=None, help="Max duration in seconds.")
    p_mon.add_argument("--max-cycles", type=int, default=None, help="Stop after N poll cycles.")
    p_mon.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_mon.set_defaults(func=_cmd_monitor)

    p_rep = sub.add_parser("report", help="Run one full read-only scan and generate consolidated reports.")
    p_rep.add_argument("--no-signatures", action="store_true", help="Skip Authenticode checks.")
    p_rep.set_defaults(func=_cmd_report)

    p_demo = sub.add_parser("demo", help="Run reproducible 100%% synthetic safe demonstration.")
    p_demo.add_argument("--output-dir", default=None, help="Custom demo output directory.")
    p_demo.add_argument("--quiet", action="store_true", help="Suppress console alert lines.")
    p_demo.set_defaults(func=_cmd_demo)

    p_test = sub.add_parser("test", help="Run automated pytest test suite.")
    p_test.set_defaults(func=_cmd_test)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError, BaselineError, RuntimeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
