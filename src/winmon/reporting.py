"""Consolidated JSON, HTML, and Markdown reporting module (Module J)."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from winmon.models import Alert, Severity
from winmon.monitor import SessionResult
from winmon.utils import get_host_summary, utc_now_iso, write_json_atomic

STANDARD_LIMITATIONS = [
    "Polling-based monitoring cannot guarantee catching short-lived processes that start and exit between poll intervals.",
    "Process metadata alone cannot confirm process injection or malicious intent; findings reflect heuristic or policy indicators.",
    "Protected/SYSTEM processes and restricted services may return AccessDenied under standard least-privilege execution and are marked unverified rather than malicious.",
    "Service ACL flags indicate potentially broad permissions from readable SDDLs and do NOT confirm an exploitable privilege-escalation vulnerability.",
    "Signature checks may return CheckUnavailable or NotChecked when disabled, inaccessible, or timed out; they are not treated as unsigned.",
    "This defensive agent never terminates, quarantines, deletes, or modifies processes, services, or operating system settings.",
]

DEFENSIVE_RECOMMENDATIONS = [
    "Review High and Critical alerts immediately with full process tree, command line, and binary hash verification.",
    "Validate newly registered automatic-start services and modified service binary paths against approved software change records.",
    "Explicitly update baselines only after confirming observed processes and services are authorized.",
    "Tune config/policies.json exclusions for legitimate local developer tools or vendor updaters to minimize false positives.",
    "Correlate indirect lineage or unsigned-binary indicators with Windows Event Logs or Sysmon where deployed.",
]


def _severity_counts(alerts: list[Alert]) -> dict[str, int]:
    counter = Counter(a.severity for a in alerts)
    return {sev.value: counter.get(sev.value, 0) for sev in Severity}


def _categorize_alerts(alerts: list[Alert]) -> dict[str, list[dict[str, Any]]]:
    parent_child = [a.to_dict() for a in alerts if a.category == "Parent-Child Anomaly"]
    suspicious_startup = [a.to_dict() for a in alerts if a.category == "Startup / Persistence"]
    unauthorized = [a.to_dict() for a in alerts if a.category == "Unauthorized Process"]
    modified_services = [
        a.to_dict()
        for a in alerts
        if a.rule_id.startswith("SVC-MOD-") or a.rule_id == "SVC-REM-001"
    ]
    service_audits = [
        a.to_dict()
        for a in alerts
        if a.category in ("Service Audit", "Service Change")
    ]
    return {
        "parent_child_anomalies": parent_child,
        "suspicious_startup_services": suspicious_startup,
        "unauthorized_or_unknown_processes": unauthorized,
        "modified_or_removed_services": modified_services,
        "service_audit_findings": service_audits,
    }


def build_report_payload(session: SessionResult) -> dict[str, Any]:
    """Assemble the complete consolidated report dictionary from a `SessionResult`."""
    sev_counts = _severity_counts(session.alerts)
    categories = _categorize_alerts(session.alerts)

    sorted_alerts = sorted(
        session.alerts,
        key=lambda a: (Severity.from_str(a.severity).rank, a.timestamp),
        reverse=True,
    )

    return {
        "report_schema_version": "1.0",
        "generated_at": utc_now_iso(),
        "data_source": session.data_source,
        "host_summary": get_host_summary(),
        "session": {
            "session_id": session.session_id,
            "started_at": session.started_at,
            "ended_at": session.ended_at,
            "monitoring_mode": session.monitoring_mode,
            "polling_interval_seconds": session.polling_interval_seconds,
            "cycles_completed": session.cycles_completed,
            "stopped_reason": session.stopped_reason,
            "alerts_log_path": session.alerts_log_path,
            "text_log_path": session.text_log_path,
        },
        "summary": {
            "total_processes_observed": session.total_processes_observed,
            "total_services_observed": session.total_services_observed,
            "peak_processes_per_cycle": session.peak_processes_per_cycle,
            "peak_services_per_cycle": session.peak_services_per_cycle,
            "total_alerts": len(session.alerts),
            "suppressed_duplicate_alerts": session.suppressed_duplicate_count,
            "alerts_by_severity": sev_counts,
            "process_tree_summary": session.process_tree_summary,
            "baseline_warnings": session.baseline_warnings,
            "session_errors": session.errors,
        },
        "baseline_comparison": {
            "process_diff": session.process_diff.to_dict() if session.process_diff else None,
            "service_diff": session.service_diff.to_dict() if session.service_diff else None,
        },
        "categorized_findings": categories,
        "alerts": [a.to_dict() for a in sorted_alerts],
        "limitations": list(STANDARD_LIMITATIONS),
        "recommended_defensive_actions": list(DEFENSIVE_RECOMMENDATIONS),
    }


def generate_json_report(session: SessionResult, output_path: Path) -> Path:
    """Write consolidated machine-readable JSON report to disk."""
    payload = build_report_payload(session)
    write_json_atomic(Path(output_path), payload)
    return Path(output_path)


def _badge_class(severity: str) -> str:
    return {
        "Critical": "badge-critical",
        "High": "badge-high",
        "Medium": "badge-medium",
        "Low": "badge-low",
        "Informational": "badge-info",
    }.get(severity, "badge-info")


def _esc(val: object) -> str:
    return html.escape("" if val is None else str(val))


def generate_html_report(session: SessionResult, output_path: Path) -> Path:
    """Write a self-contained human-readable HTML detection report."""
    payload = build_report_payload(session)
    s = payload["summary"]
    sess = payload["session"]
    sev = s["alerts_by_severity"]
    cats = payload["categorized_findings"]

    source_banner = (
        '<div class="banner banner-synthetic"><strong>DATA SOURCE: SYNTHETIC TEST DATA</strong>'
        " — Generated from safe simulated records for verification/demonstration.</div>"
        if payload["data_source"] == "synthetic"
        else '<div class="banner banner-live"><strong>DATA SOURCE: LIVE READ-ONLY TELEMETRY</strong>'
        " — Collected under least-privilege read-only access.</div>"
    )

    alert_rows = []
    for a in payload["alerts"]:
        target = a.get("service_name") or a.get("process_name") or "—"
        ids = f"PID {a['pid']} / PPID {a['ppid']}" if a.get("pid") is not None else "Service"
        evidence_str = json.dumps(a.get("evidence", {}), ensure_ascii=False)
        alert_rows.append(
            "<tr>"
            f"<td><span class='badge {_badge_class(a['severity'])}'>{_esc(a['severity'])}</span></td>"
            f"<td><code>{_esc(a['event_id'])}</code><br><small>{_esc(a['rule_id'])}</small></td>"
            f"<td>{_esc(a['category'])}<br><small>{_esc(a['event_classification'])}</small></td>"
            f"<td><strong>{_esc(target)}</strong><br><small>{_esc(ids)}</small></td>"
            f"<td>{_esc(a['reason'])}<br><small class='path'>{_esc(a.get('executable_path') or '')}</small>"
            f"<details><summary>Evidence & Action</summary>"
            f"<pre>{_esc(evidence_str)}</pre>"
            f"<p><strong>Verification:</strong> {_esc(a['verification_status'])}</p>"
            f"<p><strong>Recommended Action:</strong> {_esc(a['recommended_action'])}</p></details></td>"
            "</tr>"
        )
    alerts_table_body = (
        "\n".join(alert_rows)
        if alert_rows
        else "<tr><td colspan='5' class='empty'>No alerts generated during this session.</td></tr>"
    )

    proc_diff = payload["baseline_comparison"]["process_diff"]
    svc_diff = payload["baseline_comparison"]["service_diff"]
    diff_html = (
        "<div class='grid-2'>"
        "<div class='card'><h3>Process Baseline Comparison</h3>"
        + (
            f"<p>Baseline: <code>{_esc(proc_diff['baseline_timestamp'] or 'None loaded')}</code></p>"
            f"<ul><li>Added: <strong>{proc_diff['added_count']}</strong></li>"
            f"<li>Removed: <strong>{proc_diff['removed_count']}</strong></li>"
            f"<li>Unchanged: <strong>{proc_diff['unchanged_count']}</strong></li></ul>"
            if proc_diff
            else "<p class='muted'>Not collected in this session.</p>"
        )
        + "</div><div class='card'><h3>Service Baseline Comparison</h3>"
        + (
            f"<p>Baseline: <code>{_esc(svc_diff['baseline_timestamp'] or 'None loaded')}</code></p>"
            f"<ul><li>Added: <strong>{svc_diff['added_count']}</strong></li>"
            f"<li>Modified: <strong>{svc_diff['modified_count']}</strong></li>"
            f"<li>Removed: <strong>{svc_diff['removed_count']}</strong></li>"
            f"<li>Unchanged: <strong>{svc_diff['unchanged_count']}</strong></li></ul>"
            if svc_diff
            else "<p class='muted'>Not collected in this session.</p>"
        )
        + "</div></div>"
    )

    limitations_li = "\n".join(f"<li>{_esc(item)}</li>" for item in payload["limitations"])
    recs_li = "\n".join(f"<li>{_esc(item)}</li>" for item in payload["recommended_defensive_actions"])
    warnings_html = (
        "<div class='card warn'><h3>Warnings / Errors</h3><ul>"
        + "".join(f"<li>{_esc(w)}</li>" for w in (s["baseline_warnings"] + s["session_errors"]))
        + "</ul></div>"
        if (s["baseline_warnings"] or s["session_errors"])
        else ""
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Windows Service &amp; Process Monitoring Report — {_esc(sess['session_id'])}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 0; background: #f4f6f9; color: #1e293b; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 24px 32px; }}
  header h1 {{ margin: 0 0 6px 0; font-size: 24px; }}
  header p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
  main {{ max-width: 1200px; margin: 24px auto; padding: 0 20px 40px; }}
  .banner {{ padding: 12px 16px; border-radius: 6px; margin-bottom: 18px; font-size: 14px; }}
  .banner-synthetic {{ background: #fef3c7; border: 1px solid #f59e0b; color: #78350f; }}
  .banner-live {{ background: #dcfce7; border: 1px solid #22c55e; color: #14532d; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: #fff; border-radius: 8px; padding: 14px 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  .kpi .label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .value {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; margin-bottom: 20px; }}
  .card {{ background: #fff; border-radius: 8px; padding: 18px 20px; margin-bottom: 18px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  .card h2, .card h3 {{ margin-top: 0; }}
  .warn {{ border-left: 4px solid #f59e0b; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f8fafc; font-weight: 600; color: #334155; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .badge-critical {{ background: #991b1b; }}
  .badge-high {{ background: #dc2626; }}
  .badge-medium {{ background: #d97706; }}
  .badge-low {{ background: #0284c7; }}
  .badge-info {{ background: #64748b; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 4px; font-size: 12px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; }}
  details summary {{ cursor: pointer; color: #2563eb; margin-top: 6px; font-size: 12px; }}
  .path {{ color: #475569; word-break: break-all; }}
  .empty, .muted {{ color: #64748b; font-style: italic; }}
  footer {{ text-align: center; font-size: 12px; color: #64748b; margin-top: 24px; }}
</style>
</head>
<body>
<header>
  <h1>Windows Service &amp; Process Monitoring Agent — Detection Report</h1>
  <p>Session <strong>{_esc(sess['session_id'])}</strong> | Started {_esc(sess['started_at'])} | Ended {_esc(sess['ended_at'])} | Mode: {_esc(sess['monitoring_mode'])} ({_esc(sess['polling_interval_seconds'])}s interval, {_esc(sess['cycles_completed'])} cycle(s))</p>
</header>
<main>
  {source_banner}
  <div class="kpi-grid">
    <div class="kpi"><div class="label">Processes Observed</div><div class="value">{s['total_processes_observed']}</div></div>
    <div class="kpi"><div class="label">Services Observed</div><div class="value">{s['total_services_observed']}</div></div>
    <div class="kpi"><div class="label">Total Alerts</div><div class="value">{s['total_alerts']}</div></div>
    <div class="kpi"><div class="label">Critical</div><div class="value" style="color:#991b1b">{sev['Critical']}</div></div>
    <div class="kpi"><div class="label">High</div><div class="value" style="color:#dc2626">{sev['High']}</div></div>
    <div class="kpi"><div class="label">Medium</div><div class="value" style="color:#d97706">{sev['Medium']}</div></div>
    <div class="kpi"><div class="label">Low / Info</div><div class="value" style="color:#0284c7">{sev['Low'] + sev['Informational']}</div></div>
    <div class="kpi"><div class="label">Duplicates Suppressed</div><div class="value">{s['suppressed_duplicate_alerts']}</div></div>
  </div>

  {warnings_html}
  {diff_html}

  <div class="card">
    <h2>Category Breakdown</h2>
    <ul>
      <li>Parent–Child Anomalies: <strong>{len(cats['parent_child_anomalies'])}</strong></li>
      <li>Suspicious Startup / Persistence Services: <strong>{len(cats['suspicious_startup_services'])}</strong></li>
      <li>Unauthorized or Unknown Processes: <strong>{len(cats['unauthorized_or_unknown_processes'])}</strong></li>
      <li>Modified or Removed Services: <strong>{len(cats['modified_or_removed_services'])}</strong></li>
      <li>Service Audit / Change Findings: <strong>{len(cats['service_audit_findings'])}</strong></li>
    </ul>
  </div>

  <div class="card">
    <h2>Detailed Detection Alerts</h2>
    <table>
      <thead><tr><th>Severity</th><th>Event / Rule</th><th>Category</th><th>Target</th><th>Details &amp; Evidence</th></tr></thead>
      <tbody>{alerts_table_body}</tbody>
    </table>
  </div>

  <div class="grid-2">
    <div class="card"><h2>Detection Limitations</h2><ul>{limitations_li}</ul></div>
    <div class="card"><h2>Recommended Defensive Actions</h2><ul>{recs_li}</ul></div>
  </div>

  <footer>Generated at {_esc(payload['generated_at'])} — Defensive Read-Only Blue Team Monitoring Toolkit</footer>
</main>
</body>
</html>
"""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    return out


def generate_markdown_summary(session: SessionResult, output_path: Path | None = None) -> str:
    """Build a crisp Markdown detection summary suitable for demos and documentation."""
    payload = build_report_payload(session)
    s = payload["summary"]
    sess = payload["session"]
    sev = s["alerts_by_severity"]
    cats = payload["categorized_findings"]

    lines = [
        f"# Monitoring Summary — {sess['session_id']}",
        "",
        f"- **Data Source:** `{payload['data_source']}`",
        f"- **Started / Ended:** `{sess['started_at']}` → `{sess['ended_at']}`",
        f"- **Cycles Completed:** {sess['cycles_completed']} (stop reason: `{sess['stopped_reason']}`)",
        f"- **Processes Observed:** {s['total_processes_observed']} (peak {s['peak_processes_per_cycle']}/cycle)",
        f"- **Services Observed:** {s['total_services_observed']} (peak {s['peak_services_per_cycle']}/cycle)",
        f"- **Total Alerts:** {s['total_alerts']} (suppressed duplicates: {s['suppressed_duplicate_alerts']})",
        "",
        "## Alerts by Severity",
        "",
        "| Severity | Count |",
        "|---|---:|",
        f"| Critical | {sev['Critical']} |",
        f"| High | {sev['High']} |",
        f"| Medium | {sev['Medium']} |",
        f"| Low | {sev['Low']} |",
        f"| Informational | {sev['Informational']} |",
        "",
        "## Key Category Counts",
        "",
        f"- Parent–Child Anomalies: **{len(cats['parent_child_anomalies'])}**",
        f"- Suspicious Startup / Persistence: **{len(cats['suspicious_startup_services'])}**",
        f"- Unauthorized / Unknown Processes: **{len(cats['unauthorized_or_unknown_processes'])}**",
        f"- Modified / Removed Services: **{len(cats['modified_or_removed_services'])}**",
        "",
        "## Notable Findings",
        "",
    ]

    top = payload["alerts"][:15]
    if not top:
        lines.append("- No alerts recorded.")
    else:
        for a in top:
            tgt = a.get("service_name") or a.get("process_name") or "unknown"
            lines.append(
                f"- **[{a['severity']}] {a['rule_id']}** (`{tgt}`): {a['reason']}"
            )

    md = "\n".join(lines) + "\n"
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
    return md
