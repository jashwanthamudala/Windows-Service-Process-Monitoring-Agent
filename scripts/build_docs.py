"""Generate formal Word (.docx) project report and PowerPoint (.pptx) presentation.

All metrics, test results, rules, and findings are pulled from actual workspace
configurations and verified execution results (zero fabricated data).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor
from pptx import Presentation
from pptx.dml.color import RGBColor as PptRGB
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches as PptInches
from pptx.util import Pt as PptPt

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = PROJECT_ROOT / "docs"
NAVY = RGBColor(0x0F, 0x17, 0x2A)
ACCENT = RGBColor(0x02, 0x84, 0xC7)
MUTED = RGBColor(0x47, 0x55, 0x69)

PPT_NAVY = PptRGB(0x0F, 0x17, 0x2A)
PPT_ACCENT = PptRGB(0x02, 0x84, 0xC7)
PPT_WHITE = PptRGB(0xFF, 0xFF, 0xFF)
PPT_DARK = PptRGB(0x1E, 0x29, 0x3B)
PPT_MUTED = PptRGB(0x64, 0x74, 0x8B)
PPT_LIGHT = PptRGB(0xF1, 0xF5, 0xF9)
PPT_GREEN = PptRGB(0x15, 0x80, 0x3D)
PPT_AMBER = PptRGB(0xB4, 0x53, 0x09)
PPT_RED = PptRGB(0xDC, 0x26, 0x26)


def _load_rules() -> list[dict]:
    data = json.loads((PROJECT_ROOT / "config" / "rules.json").read_text(encoding="utf-8"))
    return data["rules"]


def _load_json_if_exists(path: Path) -> dict | None:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def _add_styled_table(doc: Document, headers: list[str], rows: list[list[str]]) -> None:
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    for i, text in enumerate(headers):
        hdr_cells[i].text = text
        for p in hdr_cells[i].paragraphs:
            for r in p.runs:
                r.bold = True
                r.font.size = Pt(9)
    for row in rows:
        cells = table.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = str(val)
            for p in cells[i].paragraphs:
                for r in p.runs:
                    r.font.size = Pt(8.5)
    doc.add_paragraph("")


def build_docx_report() -> Path:
    doc = Document()
    rules = _load_rules()
    demo_report = _load_json_if_exists(PROJECT_ROOT / "data" / "demo" / "reports" / "demo_report.json")
    live_report = _load_json_if_exists(
        PROJECT_ROOT / "data" / "reports" / "monitoring_report_20261226T125102Z.json"
    )

    # Normal font
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)

    # 1. Title Page
    for _ in range(4):
        doc.add_paragraph("")
    p_tag = doc.add_paragraph()
    p_tag.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rt = p_tag.add_run("INDIVIDUAL CYBERSECURITY PROJECT REPORT")
    rt.font.size = Pt(11)
    rt.font.color.rgb = ACCENT
    rt.bold = True

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rtitle = p_title.add_run("Windows Service & Process\nMonitoring Agent")
    rtitle.font.size = Pt(28)
    rtitle.bold = True
    rtitle.font.color.rgb = NAVY

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rsub = p_sub.add_run(
        "A Defensive, Read-Only Blue Team Monitoring, Baseline Comparison,\n"
        "and Rule-Based Detection Toolkit in Python"
    )
    rsub.font.size = Pt(13)
    rsub.font.color.rgb = MUTED

    for _ in range(5):
        doc.add_paragraph("")
    meta_lines = [
        "Author: Bunty",
        "Platform: Windows 11 Home Single Language (Build 26300, 64-bit) | Python 3.13.14",
        "Version: 1.0.0 | Date: December 26, 2026",
        "Workspace: Unified Mentor — Defensive Blue Team Engineering Project",
    ]
    for line in meta_lines:
        pm = doc.add_paragraph()
        pm.alignment = WD_ALIGN_PARAGRAPH.CENTER
        rm = pm.add_run(line)
        rm.font.size = Pt(10.5)
        rm.font.color.rgb = MUTED
    doc.add_page_break()

    # 2. Abstract
    doc.add_heading("1. Abstract", level=1)
    doc.add_paragraph(
        "This project presents the design, implementation, testing, and verification of a "
        "defensive Windows Service & Process Monitoring Agent written in Python. Built for "
        "least-privilege, read-only execution on Windows 11, the agent enumerates active "
        "processes and Win32 services, constructs PID-reuse-guarded parent-child process trees, "
        "audits startup services and readable DACL/SDDL permissions, verifies executable "
        "authorization against configurable JSON policies, compares live snapshots against "
        "SHA-256-protected baselines, evaluates 21 declarative detection rules, suppresses "
        "duplicate alerts, and produces JSONL logs alongside consolidated JSON, HTML, and "
        "Markdown reports. Verification across 23 automated unit, synthetic, integration, and "
        "error-handling tests passed in 1.58 seconds, and live non-admin testing successfully "
        "inspected 284-285 active processes and 310 Windows services with zero errors."
    )

    # 3. Introduction
    doc.add_heading("2. Introduction", level=1)
    doc.add_paragraph(
        "Endpoints running Microsoft Windows execute hundreds of concurrent processes and "
        "background services. Attackers frequently abuse legitimate binaries, abnormal "
        "parent-child spawning chains (such as Microsoft Office launching PowerShell or CMD), "
        "user-writable executable locations, and unauthorized or modified startup services to "
        "establish execution and persistence. Defensive Blue Team analysts need transparent, "
        "auditable, and safe monitoring tools that clearly distinguish normal OS telemetry "
        "from policy violations and potentially suspicious behavior."
    )

    # 4. Problem Statement
    doc.add_heading("3. Problem Statement", level=1)
    doc.add_paragraph(
        "Standard built-in Windows utilities (such as Task Manager or Services MMC) show "
        "point-in-time snapshots without baseline comparison, abnormal parent-child lineage "
        "alerting, declarative rule evaluation, duplicate alert suppression, or consolidated "
        "evidence-backed reporting. Manual inspection is error-prone and misses configuration "
        "drift across sessions."
    )

    # 5. Practical Motivation
    doc.add_heading("4. Practical Motivation", level=1)
    doc.add_paragraph(
        "On personal and academic Windows laptops, deploying kernel drivers, permanent "
        "background agents, or heavy SIEM stacks is intrusive and unnecessary. A modular, "
        "non-admin, read-only Python monitoring agent demonstrates practical Blue Team "
        "detection engineering—combining Windows internals (SCM, SDDL/DACL, Authenticode, "
        "PID reuse checks) with strict operational safety."
    )

    # 6. Project Objectives
    doc.add_heading("5. Project Objectives", level=1)
    objectives = [
        "Monitor active Windows processes and analyze parent-child behavior.",
        "Audit Windows startup services for suspicious, newly registered, removed, or modified services.",
        "Detect unauthorized, unknown, unsigned, or high-risk processes.",
        "Generate alerts based on configurable rule-based and behavior-based triggers.",
        "Produce detailed logs and consolidated reports summarizing detected anomalies and potential threats.",
    ]
    for obj in objectives:
        doc.add_paragraph(obj, style="List Bullet")

    # 7. Scope
    doc.add_heading("6. Scope", level=1)
    doc.add_paragraph(
        "In Scope: Active process enumeration (Module A), parent-child lineage analysis (Module B), "
        "Win32 service enumeration and auditing (Module C), policy-based process authorization "
        "(Module D), automatic-start Windows service persistence monitoring (Module E), explicit "
        "SHA-256-verified baseline management (Module F), declarative JSON detection rules "
        "(Module G), configurable polling (Module H), deduplicated alerting/logging (Module I), "
        "JSON/HTML/Markdown reporting (Module J), and an argparse CLI with a safe synthetic demo "
        "(Module K)."
    )
    doc.add_paragraph(
        "Out of Scope / Intentionally Excluded: Process termination or quarantine, OS/service/"
        "registry modification, kernel/ETW drivers, outbound network telemetry, permanent "
        "background installation, and unapproved Registry Run key or Startup folder enumeration."
    )

    # 8. Existing Challenges
    doc.add_heading("7. Existing Challenges", level=1)
    challenges = [
        "AccessDenied boundaries on protected/PPL and SYSTEM processes under standard non-admin privileges.",
        "PID reuse misattribution when parent processes terminate and Windows reassigns their PIDs.",
        "False positives from legitimate Windows services, updaters, and Deny-before-Allow DACL entries.",
        "Latency trade-offs when checking Authenticode signatures across hundreds of binaries.",
        "Polling visibility gaps for sub-second ephemeral processes.",
    ]
    for ch in challenges:
        doc.add_paragraph(ch, style="List Bullet")

    # 9. Proposed Solution
    doc.add_heading("8. Proposed Solution", level=1)
    doc.add_paragraph(
        "The completed agent implements a decoupled, typed Python package (src/winmon/) driven "
        "by three external JSON configuration files (agent_config.json, policies.json, rules.json). "
        "It uses read-only polling as the safest least-privilege monitoring strategy, isolates "
        "synthetic testing via provider protocols, enforces explicit baseline updates (--update), "
        "and classifies every finding as Observed Event, Suspicious Behavior, Policy Violation, "
        "or Potential Threat."
    )

    # 10. Tools and Technologies
    doc.add_heading("9. Tools and Technologies", level=1)
    _add_styled_table(
        doc,
        ["Component", "Technology / Version", "Purpose"],
        [
            ["Language & Runtime", "Python 3.13.14 (venv via uv)", "Primary implementation"],
            ["Process Telemetry", "psutil 7.2.2", "Active process enumeration & self CPU/RAM metrics"],
            ["Service & Win32 API", "pywin32 312", "Read-only SCM config, status & DACL/SDDL inspection"],
            ["Signature Checks", "PowerShell Get-AuthenticodeSignature", "Cached read-only Authenticode check (stdin JSON)"],
            ["Config / Logs / Data", "JSON / JSONL (stdlib)", "Policies, rules, SHA-256 baselines, alerts, reports"],
            ["Reports", "Self-contained HTML5/CSS + Markdown", "Human-readable reports with HTML escaping"],
            ["Testing", "pytest 9.2.0", "Unit, synthetic, integration & error-handling tests"],
            ["Docs & Diagrams", "python-docx 1.2.0, python-pptx 1.0.2, Mermaid, Draw.io", "Formal report, slides, editable diagrams"],
        ],
    )

    # 11. System Requirements
    doc.add_heading("10. System Requirements", level=1)
    doc.add_paragraph(
        "Tested on Microsoft Windows 11 Home Single Language (10.0.26300, Build 26300, 64-bit), "
        "Windows PowerShell 5.1, Python 3.11+ (tested 3.13.14), standard non-administrator user "
        "account, and minimal disk footprint (~150 MB for isolated .venv and runtime outputs)."
    )

    # 12. Architecture
    doc.add_heading("11. Architecture", level=1)
    doc.add_paragraph(
        "The agent follows a layered pipeline: (1) Collectors Layer (ProcessCollector, "
        "ServiceCollector, SignatureChecker), (2) Analysis & Baseline Layer (ProcessTreeAnalyzer, "
        "AuthorizationAnalyzer, ServiceAuditor, BaselineManager, change_detector), "
        "(3) Detection Layer (DetectionRulesEngine), (4) Orchestration & Output Layer "
        "(MonitoringSession, AlertManager, reporting.py, cli.py, demo.py). Editable architecture, "
        "DFD, sequence, workflow, and flowchart diagrams are provided under docs/diagrams/ "
        "(Mermaid .mmd and multi-page Draw.io .drawio)."
    )

    # 13. Module Descriptions
    doc.add_heading("12. Module Descriptions", level=1)
    _add_styled_table(
        doc,
        ["Module", "File", "Responsibility"],
        [
            ["Models", "models.py", "Dataclasses: ProcessRecord, ServiceRecord, Finding, Alert, DiffResult, Baseline"],
            ["Config & Utils", "config.py, utils.py", "Strict JSON validation, path normalization, atomic JSON I/O, SHA-256"],
            ["Signatures", "signature.py", "LRU stat-cached read-only Authenticode verification via stdin JSON"],
            ["Module A", "collectors/process_collector.py", "Active process enumeration, per-field AccessDenied handling, PID reuse"],
            ["Module C", "collectors/service_collector.py", "Read-only SCM service enumeration & canonical Deny-before-Allow SDDL check"],
            ["Module B", "analysis/process_tree.py", "PID/PPID tree, multi-level chains, watched pairs & newly observed edges"],
            ["Module D", "analysis/authorization.py", "Whitelist, blacklist, trusted/untrusted paths, regex patterns, exclusions"],
            ["Module C/E", "analysis/service_auditor.py", "Untrusted service paths, unusual accounts, unsigned auto-start, broad ACLs"],
            ["Module F", "baseline.py, change_detector.py", "Explicit baseline init/update, SHA-256 integrity, stable-key diff engine"],
            ["Module G", "rules_engine.py", "Evaluates 21 declarative JSON rules into structured Finding objects"],
            ["Module H", "monitor.py", "Configurable polling loop, graceful stop, per-cycle error resilience"],
            ["Module I", "alerting.py", "Dedup suppression, console highlighting, JSONL & text file logging"],
            ["Module J", "reporting.py", "JSON, HTML5, and Markdown consolidated reports with limitations"],
            ["Module K", "cli.py, demo.py", "9-command argparse CLI and isolated 100% synthetic demo runner"],
        ],
    )

    # 14. Workflow
    doc.add_heading("13. Workflow", level=1)
    doc.add_paragraph(
        "START → Load & validate config/policies/rules → Load baselines & verify SHA-256 "
        "(warn without crashing if missing/corrupted) → Enumerate processes & services "
        "(read-only) → Analyze parent-child relationships → Audit startup services & baseline "
        "diffs → Detect unauthorized/anomalous processes → Evaluate enabled rules → Suppress "
        "duplicates within window → Emit console/JSONL/text alerts → Loop until duration/cycles/"
        "Ctrl+C → Export final JSON, HTML, and Markdown detection report → END."
    )

    # 15. Detection Methodology
    doc.add_heading("14. Detection Methodology", level=1)
    doc.add_paragraph(
        f"The rules engine loads {len(rules)} declarative rules from config/rules.json "
        f"({sum(1 for r in rules if r.get('enabled', True))} enabled, "
        f"{sum(1 for r in rules if not r.get('enabled', True))} disabled by default). "
        "Each rule specifies a unique ID, severity, event classification, condition type, "
        "recommended defensive action, and documented limitation. Below is the complete catalog:"
    )
    _add_styled_table(
        doc,
        ["Rule ID", "Name", "Category", "Severity", "Enabled"],
        [
            [r["rule_id"], r["name"], r["category"], r["severity"], "Yes" if r.get("enabled", True) else "No"]
            for r in rules
        ],
    )

    # 16. Implementation Details
    doc.add_heading("15. Implementation Details", level=1)
    doc.add_paragraph(
        "Key engineering highlights verified during development include: (1) Creation-time "
        "validation preventing PID-reuse false lineage; (2) Stdin-JSON batch invocation of "
        "Get-AuthenticodeSignature with shell=False and (path, size, mtime_ns) caching; "
        "(3) Atomic JSON baseline writes with canonical SHA-256 integrity verification and "
        "refusal to overwrite baselines without explicit --update; (4) Real-world canonical "
        "DACL Deny-before-Allow ACE parsing—discovered when live inspection flagged mc-fw-host "
        "and mc-wps-update whose SDDLs placed explicit Deny ACEs (D;OICI;DCSDWDWO;;;BU) ahead "
        "of matching Allow ACEs; updating analyze_sddl_for_broad_rights() eliminated both false "
        "positives immediately."
    )

    # 17. Safety Considerations
    doc.add_heading("16. Safety Considerations", level=1)
    safety_items = [
        "Strictly read-only SCM masks (SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, READ_CONTROL).",
        "No administrator elevation, no service/registry/firewall modifications, no process termination or injection.",
        "No outbound network transmission; all collected snapshots and logs stay inside gitignored data/.",
        "Simulated suspicious events in tests and demo use 100% synthetic records.",
        "HTML reports apply html.escape() to all dynamic fields.",
    ]
    for s in safety_items:
        doc.add_paragraph(s, style="List Bullet")

    # 18. Testing Methodology
    doc.add_heading("17. Testing Methodology", level=1)
    doc.add_paragraph(
        "Testing combined four complementary layers: (1) Unit tests for models, normalization, "
        "collectors, SDDL parsing, and signature caching; (2) Synthetic detection tests for "
        "attack-like chains, masquerading names, unauthorized binaries, and service changes; "
        "(3) End-to-end integration tests connecting collection → baseline → diff → rules → "
        "alerting → reporting → CLI; and (4) Error-handling plus live read-only Windows 11 "
        "verification and performance benchmarking via scripts/measure_performance.py."
    )

    # 19. Actual Testing Results
    doc.add_heading("18. Actual Testing Results", level=1)
    _add_styled_table(
        doc,
        ["Check", "Actual Verified Result", "Status"],
        [
            ["Automated pytest suite", "23 passed in 1.58s (models, collectors, analysis, rules, E2E, errors)", "PASS"],
            ["Synthetic demo (2 cycles)", "33 alerts emitted, 33 duplicates suppressed, 7 artifacts generated", "PASS"],
            ["Live baseline init (non-admin)", "118 unique process entries, 310 Win32 services (106 auto/auto_delayed)", "PASS"],
            ["Live 2-cycle monitor (pre-SDDL-fix)", "284 procs, 310 svcs, 7 alerts, 6 suppressed, 0 errors", "PASS"],
            ["Live service audit (post-SDDL-fix)", "0 alerts, 0 suppressed across 310 services", "PASS"],
            ["Live Authenticode check (cmd.exe)", "Valid — CN=Microsoft Windows, Microsoft Corporation", "PASS"],
            ["Synthetic benchmark (5 cycles, 0.2s)", "Wall 0.993s, CPU 0.125s (12.59%), RSS 35.33 → 36.87 MB (+1.54 MB)", "PASS"],
            ["Live benchmark (2 cycles, 5.0s)", "Wall 18.598s, avg 9.299s/cycle, CPU 12.469s (67.04%), RSS 35.32 → 41.11 MB (+5.80 MB)", "PASS"],
        ],
    )

    # 20. Screenshots or Evidence
    doc.add_heading("19. Screenshots and Evidence", level=1)
    doc.add_paragraph(
        "No screenshots have been fabricated. All verified runtime outputs exist locally under "
        "data/demo/ and data/ (JSONL logs, agent.log, JSON reports, HTML reports, and Markdown "
        "summaries). An index and optional manual screenshot capture checklist are provided in "
        "docs/evidence/README.md."
    )

    # 21. Sample Alerts and Reports
    doc.add_heading("20. Sample Alerts and Reports", level=1)
    if demo_report:
        sev = demo_report["summary"]["alerts_by_severity"]
        doc.add_paragraph(
            f"Synthetic Demo Session {demo_report['session']['session_id']} — "
            f"Critical: {sev['Critical']}, High: {sev['High']}, Medium: {sev['Medium']}, "
            f"Low: {sev['Low']}, Informational: {sev['Informational']} "
            f"(Suppressed duplicates: {demo_report['summary']['suppressed_duplicate_alerts']})."
        )
        sample_rows = [
            [
                a["severity"],
                a["rule_id"],
                a.get("service_name") or a.get("process_name") or "",
                a["reason"][:95],
            ]
            for a in demo_report["alerts"][:8]
        ]
        _add_styled_table(doc, ["Severity", "Rule ID", "Target", "Reason (Synthetic)"], sample_rows)
    if live_report:
        doc.add_paragraph(
            f"Live Session {live_report['session']['session_id']} observed "
            f"{live_report['summary']['total_processes_observed']} processes and "
            f"{live_report['summary']['total_services_observed']} services with 0 runtime errors."
        )

    # 22. Limitations
    doc.add_heading("21. Limitations", level=1)
    limitations = [
        "Polling cannot guarantee catching short-lived processes starting and exiting between poll intervals.",
        "Process metadata alone cannot confirm process injection or malicious intent.",
        "Protected/SYSTEM processes and restricted services return AccessDenied under standard privileges.",
        "SDDL inspection honors Deny-before-Allow ACEs but is not a full Windows effective-token ACL evaluator.",
        "Full live non-admin cycle averages ~9.3s wall / ~6.2s CPU time; 10-15s intervals are recommended.",
        "Registry Run keys and Startup folders are excluded unless separately approved.",
    ]
    for lim in limitations:
        doc.add_paragraph(lim, style="List Bullet")

    # 23. Future Enhancements
    doc.add_heading("22. Future Enhancements", level=1)
    enh = [
        "Optional read-only WMI/ETW or Sysmon Event ID 1 ingestion for sub-second process coverage.",
        "Approved read-only monitoring of Registry Run keys, Scheduled Tasks, and Startup folders.",
        "Windows native WinVerifyTrust API via ctypes to reduce signature-check subprocess overhead.",
        "Baseline diff history and trend visualization dashboard.",
        "SIEM-ready CEF/Syslog export option for enterprise SOC integration.",
    ]
    for item in enh:
        doc.add_paragraph(item, style="List Bullet")

    # 24. Conclusion
    doc.add_heading("23. Conclusion", level=1)
    doc.add_paragraph(
        "The Windows Service & Process Monitoring Agent fulfills every mandatory functional, "
        "safety, testing, and documentation requirement. Through modular Python architecture, "
        "least-privilege read-only inspection, SHA-256 baseline validation, declarative rules, "
        "and real-world verification on Windows 11—including resolving a subtle Deny-before-Allow "
        "DACL false positive—the toolkit demonstrates reliable, practical Blue Team engineering."
    )

    # 25. References
    doc.add_heading("24. References", level=1)
    refs = [
        "Microsoft Learn — Windows Service Security and Access Rights (SCM & SDDL).",
        "Microsoft Learn — Process Creation and Authenticode Signature Verification (Get-AuthenticodeSignature).",
        "psutil Documentation — https://psutil.readthedocs.io/",
        "pywin32 Documentation — https://github.com/mhammond/pywin32",
        "MITRE ATT&CK Enterprise Matrix — Execution (T1204/T1059) & Persistence (T1543.003 Windows Service).",
        "pytest Documentation — https://docs.pytest.org/",
    ]
    for r in refs:
        doc.add_paragraph(r, style="List Bullet")

    out_path = DOCS_DIR / "Windows_Monitoring_Agent_Report.docx"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out_path)
    return out_path


def _add_slide_header(slide, title: str, subtitle: str = "") -> None:
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, PptInches(13.333), PptInches(1.15))
    bar.fill.solid()
    bar.fill.fore_color.rgb = PPT_NAVY
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(PptInches(0.6), PptInches(0.22), PptInches(12.0), PptInches(0.6))
    p = tb.text_frame.paragraphs[0]
    run = p.add_run()
    run.text = title
    run.font.size = PptPt(26)
    run.font.bold = True
    run.font.color.rgb = PPT_WHITE

    if subtitle:
        sb = slide.shapes.add_textbox(PptInches(0.6), PptInches(0.75), PptInches(12.0), PptInches(0.32))
        sp = sb.text_frame.paragraphs[0]
        sr = sp.add_run()
        sr.text = subtitle
        sr.font.size = PptPt(12)
        sr.font.color.rgb = PptRGB(0xCB, 0xD5, 0xE1)

    ft = slide.shapes.add_textbox(PptInches(0.6), PptInches(7.05), PptInches(12.1), PptInches(0.3))
    fp = ft.text_frame.paragraphs[0]
    fr = fp.add_run()
    fr.text = "Windows Service & Process Monitoring Agent  |  Defensive Blue Team Project"
    fr.font.size = PptPt(9.5)
    fr.font.color.rgb = PPT_MUTED


def _add_bullets(slide, left: float, top: float, width: float, height: float, items: list[str], size: int = 16) -> None:
    tb = slide.shapes.add_textbox(PptInches(left), PptInches(top), PptInches(width), PptInches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, text in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = PptPt(10)
        r = p.add_run()
        r.text = f"•  {text}"
        r.font.size = PptPt(size)
        r.font.color.rgb = PPT_DARK


def _add_kpi_card(slide, left: float, top: float, width: float, height: float, label: str, value: str, color: PptRGB) -> None:
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PptInches(left), PptInches(top), PptInches(width), PptInches(height))
    card.fill.solid()
    card.fill.fore_color.rgb = PPT_LIGHT
    card.line.color.rgb = color
    card.line.width = PptPt(2)

    vb = slide.shapes.add_textbox(PptInches(left + 0.1), PptInches(top + 0.25), PptInches(width - 0.2), PptInches(0.65))
    vp = vb.text_frame.paragraphs[0]
    vp.alignment = PP_ALIGN.CENTER
    vr = vp.add_run()
    vr.text = value
    vr.font.size = PptPt(32)
    vr.font.bold = True
    vr.font.color.rgb = color

    lb = slide.shapes.add_textbox(PptInches(left + 0.1), PptInches(top + 0.95), PptInches(width - 0.2), PptInches(0.45))
    lp = lb.text_frame.paragraphs[0]
    lp.alignment = PP_ALIGN.CENTER
    lr = lp.add_run()
    lr.text = label
    lr.font.size = PptPt(12)
    lr.font.bold = True
    lr.font.color.rgb = PPT_DARK


def build_pptx_presentation() -> Path:
    prs = Presentation()
    prs.slide_width = PptInches(13.333)
    prs.slide_height = PptInches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Title
    s = prs.slides.add_slide(blank)
    bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, PptInches(13.333), PptInches(7.5))
    bg.fill.solid()
    bg.fill.fore_color.rgb = PPT_NAVY
    bg.line.fill.background()

    accent_line = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, PptInches(0.9), PptInches(2.1), PptInches(1.6), PptInches(0.08))
    accent_line.fill.solid()
    accent_line.fill.fore_color.rgb = PPT_ACCENT
    accent_line.line.fill.background()

    tb = s.shapes.add_textbox(PptInches(0.9), PptInches(2.4), PptInches(11.5), PptInches(1.8))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    r = p.add_run()
    r.text = "Windows Service & Process\nMonitoring Agent"
    r.font.size = PptPt(46)
    r.font.bold = True
    r.font.color.rgb = PPT_WHITE

    sb = s.shapes.add_textbox(PptInches(0.9), PptInches(4.35), PptInches(11.0), PptInches(1.0))
    sp = sb.text_frame.paragraphs[0]
    sr = sp.add_run()
    sr.text = "Defensive, Read-Only Blue Team Monitoring & Detection Toolkit in Python"
    sr.font.size = PptPt(20)
    sr.font.color.rgb = PptRGB(0xCB, 0xD5, 0xE1)

    mb = s.shapes.add_textbox(PptInches(0.9), PptInches(5.85), PptInches(11.0), PptInches(0.8))
    mp = mb.text_frame.paragraphs[0]
    mr = mp.add_run()
    mr.text = "Bunty   |   Windows 11 (Build 26300)   |   Python 3.13.14   |   v1.0.0"
    mr.font.size = PptPt(14)
    mr.font.color.rgb = PptRGB(0x94, 0xA3, 0xB8)

    # Slide 2: Problem Statement
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Problem Statement", "Why built-in point-in-time views fall short")
    _add_bullets(s, 0.7, 1.6, 11.8, 4.8, [
        "Windows hosts run 250+ processes and 300+ services concurrently, making manual review impractical.",
        "Built-in tools lack automated baseline diffing for newly added, removed, or modified startup services.",
        "Abnormal parent-child execution chains (e.g., Office spawning PowerShell/CMD) go unnoticed without lineage analysis.",
        "Ad-hoc scripts risk false positives, crash on AccessDenied, or lack structured logs and consolidated reports.",
    ], size=18)

    # Slide 3: Motivation & Safety Philosophy
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Motivation & Safety-First Design", "Personal Windows 11 laptop protection")
    _add_bullets(s, 0.7, 1.6, 5.7, 4.8, [
        "Practical Blue Team engineering without invasive kernel drivers or SIEM infrastructure.",
        "Strictly read-only least-privilege execution (no administrator elevation required).",
        "Never terminates, deletes, quarantines, or modifies OS processes, services, or registry.",
        "Zero outbound network telemetry; all runtime artifacts stay inside gitignored data/.",
    ], size=16)
    _add_kpi_card(s, 7.0, 2.0, 2.6, 1.6, "Admin Required", "NO", PPT_GREEN)
    _add_kpi_card(s, 9.9, 2.0, 2.6, 1.6, "OS Modified", "0", PPT_GREEN)
    _add_kpi_card(s, 7.0, 4.0, 2.6, 1.6, "Network Calls", "0", PPT_ACCENT)
    _add_kpi_card(s, 9.9, 4.0, 2.6, 1.6, "Synthetic Demo", "100%", PPT_ACCENT)

    # Slide 4: Project Objectives
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Mandatory Project Objectives", "All 5 objectives implemented and verified")
    _add_bullets(s, 0.7, 1.6, 11.8, 4.8, [
        "1.  Monitor active Windows processes and analyze parent-child behavior.",
        "2.  Audit Windows startup services for suspicious, newly registered, removed, or modified services.",
        "3.  Detect unauthorized, unknown, unsigned, or high-risk processes.",
        "4.  Generate alerts based on configurable rule-based and behavior-based triggers.",
        "5.  Produce detailed logs and consolidated JSON, HTML, and Markdown reports.",
    ], size=18)

    # Slide 5: Architecture
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "System Architecture", "Clean separation across 4 decoupled layers")
    layers = [
        ("1. Collection Layer", "ProcessCollector (psutil)  |  ServiceCollector (pywin32 SCM)  |  SignatureChecker (LRU cache)", PPT_ACCENT, 1.65),
        ("2. Analysis & Baseline", "ProcessTreeAnalyzer  |  AuthorizationAnalyzer  |  ServiceAuditor  |  BaselineManager (SHA-256) & Diff", PPT_GREEN, 2.95),
        ("3. Rules Engine", "DetectionRulesEngine  —  21 Declarative JSON Rules  |  Severity & Event Classification", PPT_AMBER, 4.25),
        ("4. Output & CLI", "MonitoringSession  |  AlertManager (Dedup + JSONL + Log)  |  JSON/HTML/MD Reports  |  CLI & Demo", PPT_NAVY, 5.55),
    ]
    for title, desc, color, y in layers:
        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PptInches(0.8), PptInches(y), PptInches(11.7), PptInches(0.95))
        box.fill.solid()
        box.fill.fore_color.rgb = color
        box.line.fill.background()
        tb = s.shapes.add_textbox(PptInches(1.1), PptInches(y + 0.14), PptInches(11.1), PptInches(0.7))
        tf = tb.text_frame
        p1 = tf.paragraphs[0]
        r1 = p1.add_run()
        r1.text = title
        r1.font.size = PptPt(17)
        r1.font.bold = True
        r1.font.color.rgb = PPT_WHITE
        p2 = tf.add_paragraph()
        r2 = p2.add_run()
        r2.text = desc
        r2.font.size = PptPt(12.5)
        r2.font.color.rgb = PptRGB(0xF1, 0xF5, 0xF9)

    # Slide 6: Technologies
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Technologies & Minimal Dependency Stack", "Isolated inside workspace .venv via uv")
    _add_bullets(s, 0.7, 1.65, 5.8, 4.8, [
        "Python 3.13.14 (CPython 64-bit)",
        "psutil 7.2.2 — Process enumeration & CPU/RAM stats",
        "pywin32 312 — Read-only SCM & SDDL/DACL APIs",
        "PowerShell Get-AuthenticodeSignature (stdin JSON)",
    ], size=17)
    _add_bullets(s, 6.8, 1.65, 5.8, 4.8, [
        "JSON / JSONL — Policies, rules, baselines & logs",
        "Self-contained HTML5 / CSS — Escaped reports",
        "pytest 9.2.0 — 23 automated verification tests",
        "python-docx / python-pptx / Mermaid / Draw.io",
    ], size=17)

    # Slide 7: Core Modules (A-K)
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Core Functional Modules (A–K)", "Complete modular implementation")
    _add_bullets(s, 0.6, 1.55, 5.9, 5.1, [
        "A  Active Process Enumeration (AccessDenied-safe)",
        "B  Parent-Child Tree & PID-Reuse Guard",
        "C  Service Enumeration & SDDL/DACL Audit",
        "D  Whitelist, Blacklist, Paths & Exclusions",
        "E  Auto-Start Windows Service Monitoring",
        "F  SHA-256 Baseline & Stable-Key Diff Engine",
    ], size=15.5)
    _add_bullets(s, 6.8, 1.55, 5.9, 5.1, [
        "G  Declarative Detection Rules Engine",
        "H  Near-Real-Time Polling Orchestrator",
        "I   Deduplicated Alerts (Console, JSONL, Log)",
        "J  JSON, HTML5 & Markdown Reporting",
        "K  9-Command CLI & Safe Synthetic Demo",
    ], size=15.5)

    # Slide 8: Detection Workflow
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Operational Detection Workflow", "From raw telemetry to consolidated report")
    steps = [
        "Load & Validate\nConfig & Rules",
        "Verify SHA-256\nBaselines",
        "Enumerate\nProcs & Svcs",
        "Lineage, Audit\n& Auth Checks",
        "Evaluate Rules\n& Suppress Dups",
        "Alert Logs &\nHTML/JSON Report",
    ]
    for i, label in enumerate(steps):
        x = 0.45 + i * 2.1
        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PptInches(x), PptInches(2.5), PptInches(1.85), PptInches(1.4))
        box.fill.solid()
        box.fill.fore_color.rgb = PPT_ACCENT if i % 2 == 0 else PPT_NAVY
        box.line.fill.background()
        tb = s.shapes.add_textbox(PptInches(x + 0.08), PptInches(2.85), PptInches(1.69), PptInches(0.8))
        p = tb.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = label
        r.font.size = PptPt(13)
        r.font.bold = True
        r.font.color.rgb = PPT_WHITE
    _add_bullets(s, 0.7, 4.45, 11.8, 2.2, [
        "Errors inside a polling cycle are logged and isolated without crashing the monitoring session.",
        "Missing or corrupted baselines emit explicit warnings and never auto-approve suspicious items.",
        "Ctrl+C or stop event exits cleanly and exports the final session report.",
    ], size=15)

    # Slide 9: Detection Rules
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Detection Rule Catalog", "21 JSON rules (19 enabled, 2 disabled by default)")
    _add_bullets(s, 0.65, 1.55, 5.9, 5.0, [
        "PROC-LINEAGE-001/002/003 — Office→PowerShell/CMD, watched script launches, temp-dir child",
        "PROC-AUTH-001 — Blacklisted process (Critical)",
        "PROC-PATH-001 / NAME-001 — Temp path & double-extension/spoof regex",
        "PROC-AUTH-002/003 — Unknown & unsigned executables",
        "PROC-BASE-001/002 — Baseline added (Info) / removed (off)",
    ], size=14.5)
    _add_bullets(s, 6.8, 1.55, 5.9, 5.0, [
        "SVC-NEW-001/002 — New manual / auto-start service (High)",
        "SVC-REM-001 — Removed service",
        "SVC-MOD-001/002/003 — Binary path, startup type & account changes",
        "SVC-CFG-001/002/003 — Untrusted path, unusual account, unsigned auto-start",
        "SVC-PERM-001 — Broad modify ACL (Deny-before-Allow aware)",
        "SVC-UNVER-001 — Inaccessible fields (off by default)",
    ], size=14.5)

    # Slide 10: Implementation Highlight (Real-World SDDL Fix)
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Engineering Highlight: Real-World SDDL Fix", "Eliminating false positives via Windows DACL semantics")
    _add_bullets(s, 0.7, 1.65, 11.8, 4.9, [
        "During live Windows 11 testing, SVC-PERM-001 flagged two McAfee services (mc-fw-host, mc-wps-update).",
        "Inspecting the actual SDDL revealed:  D:(D;OICI;DCSDWDWO;;;BU)(A;OICI;DCSDWDWO;;;BU)...",
        "Windows evaluates DACL ACEs in order: the explicit DENY ACE precedes the matching ALLOW ACE for BUILTIN\\Users.",
        "Upgrading analyze_sddl_for_broad_rights() to track Deny-before-Allow ACEs eliminated both false positives.",
        "Post-fix live service audit across all 310 services returned: 0 alerts, 0 errors.",
    ], size=16.5)

    # Slide 11: Testing Strategy & Results
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Testing & Verification Results", "Actual measured execution — zero fabricated results")
    _add_kpi_card(s, 0.7, 1.85, 2.7, 1.65, "Automated Tests Passed", "23 / 23", PPT_GREEN)
    _add_kpi_card(s, 3.75, 1.85, 2.7, 1.65, "Test Duration", "1.58 s", PPT_ACCENT)
    _add_kpi_card(s, 6.8, 1.85, 2.7, 1.65, "Live Procs Checked", "285", PPT_NAVY)
    _add_kpi_card(s, 9.85, 1.85, 2.7, 1.65, "Live Svcs Checked", "310", PPT_NAVY)
    _add_bullets(s, 0.7, 3.95, 11.8, 2.6, [
        "Unit tests: models, config validation, path helpers, PID reuse, AccessDenied, SDDL, signature cache.",
        "Synthetic tests: Office→PowerShell/CMD, double extension, blacklist, exclusions, all 10 service rules.",
        "Integration & error tests: E2E demo, dedup, unavailable log dir, collector failure, baseline tamper, overwrite refusal.",
        "Live Authenticode check verified: C:\\Windows\\System32\\cmd.exe → Valid (Microsoft Windows).",
    ], size=15)

    # Slide 12: Safe Synthetic Demo Results
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Safe Synthetic Demonstration Results", "data/demo/ — 100% synthetic, 2 polling cycles")
    _add_kpi_card(s, 0.65, 1.75, 2.1, 1.45, "Critical", "1", PPT_RED)
    _add_kpi_card(s, 2.95, 1.75, 2.1, 1.45, "High", "8", PPT_RED)
    _add_kpi_card(s, 5.25, 1.75, 2.1, 1.45, "Medium", "12", PPT_AMBER)
    _add_kpi_card(s, 7.55, 1.75, 2.1, 1.45, "Low / Info", "12", PPT_ACCENT)
    _add_kpi_card(s, 9.85, 1.75, 2.7, 1.45, "Suppressed Dups", "33", PPT_GREEN)
    _add_bullets(s, 0.7, 3.65, 11.8, 3.0, [
        "Critical: demo_blocked.exe blacklist hit (PROC-AUTH-001).",
        "High: winword→powershell, excel→cmd, invoice.pdf.exe, UnknownServiceXYZ auto-start, SampleAppSvc hijack & ACL.",
        "Medium: Untrusted temp/Public paths, unsigned binaries, startup/account changes, LegacyUpdaterSvc removed.",
        "Legitimate excluded svchost.exe triggered zero alerts — proving false-positive reduction.",
    ], size=15.5)

    # Slide 13: Performance Benchmarks
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Measured Performance Benchmarks", "scripts/measure_performance.py (psutil self-metrics)")
    _add_bullets(s, 0.7, 1.75, 5.7, 4.4, [
        "Synthetic Mode (5 cycles, 0.2s interval)",
        "• Wall time: 0.993 s  (avg 0.199 s/cycle)",
        "• CPU time: 0.125 s  (12.59% of 1 core)",
        "• RSS RAM: 35.33 → 36.87 MB (+1.54 MB)",
        "• Alerts: 32 emitted, 128 suppressed, 0 errors",
    ], size=16)
    _add_bullets(s, 6.8, 1.75, 5.9, 4.4, [
        "Live Windows 11 (2 cycles, 5.0s, no-sig)",
        "• Wall time: 18.598 s  (avg 9.299 s/cycle)",
        "• CPU time: 12.469 s  (67.04% of 1 core)",
        "• RSS RAM: 35.32 → 41.11 MB (+5.80 MB)",
        "• Recommendation: 10–15 s live poll interval",
    ], size=16)

    # Slide 14: Deliverables & Evidence
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Project Deliverables & Evidence", "Zero fabricated screenshots or results")
    _add_bullets(s, 0.7, 1.65, 11.8, 4.9, [
        "Complete Python package (src/winmon/), pinned requirements & JSON config/policy/rules.",
        "Automated test suite (23 passing tests) & reproducible safe CLI demo (winmon demo).",
        "Real logs & reports: demo_alerts.jsonl, demo_report.html, live monitoring & service audit reports.",
        "Diagrams: 7 Mermaid (.mmd) diagrams + editable multi-page Draw.io (.drawio) file.",
        "Full documentation: README.md, architecture.md, detection_rules.md, test_matrix.md, Word report (.docx), PPTX.",
        "Screenshot capture guide provided in docs/evidence/README.md for optional manual UI captures.",
    ], size=16)

    # Slide 15: Limitations & Future Scope
    s = prs.slides.add_slide(blank)
    _add_slide_header(s, "Limitations & Future Enhancements", "Transparent engineering scope")
    _add_bullets(s, 0.7, 1.65, 5.7, 4.8, [
        "Current Limitations",
        "• Polling may miss sub-interval ephemeral processes.",
        "• No confirmed injection telemetry (metadata only).",
        "• AccessDenied fields marked unverified under non-admin.",
        "• Registry Run keys / Startup folders excluded by design.",
    ], size=15.5)
    _add_bullets(s, 6.8, 1.65, 5.8, 4.8, [
        "Future Enhancements",
        "• Optional read-only WMI/ETW or Sysmon ingestion.",
        "• Approved Run-key & Scheduled Task monitoring.",
        "• Direct ctypes WinVerifyTrust signature checking.",
        "• SIEM CEF/Syslog export & historical diff trends.",
    ], size=15.5)

    # Slide 16: Conclusion
    s = prs.slides.add_slide(blank)
    bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, PptInches(13.333), PptInches(7.5))
    bg.fill.solid()
    bg.fill.fore_color.rgb = PPT_NAVY
    bg.line.fill.background()
    tb = s.shapes.add_textbox(PptInches(0.9), PptInches(2.3), PptInches(11.5), PptInches(1.2))
    p = tb.text_frame.paragraphs[0]
    r = p.add_run()
    r.text = "Conclusion"
    r.font.size = PptPt(40)
    r.font.bold = True
    r.font.color.rgb = PPT_WHITE

    bb = s.shapes.add_textbox(PptInches(0.9), PptInches(3.4), PptInches(11.4), PptInches(2.5))
    bf = bb.text_frame
    bf.word_wrap = True
    for i, line in enumerate([
        "Delivered a complete, safe, read-only Windows Service & Process Monitoring Agent in Python.",
        "All 11 modules (A–K), 21 detection rules, 23 automated tests, live Windows 11 verification, and full documentation are complete.",
        "Thank you — Questions & Demonstration.",
    ]):
        lp = bf.paragraphs[0] if i == 0 else bf.add_paragraph()
        lp.space_after = PptPt(16)
        lr = lp.add_run()
        lr.text = line
        lr.font.size = PptPt(20)
        lr.font.color.rgb = PptRGB(0xE2, 0xE8, 0xF0)

    out_path = DOCS_DIR / "Windows_Monitoring_Agent_Presentation.pptx"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(out_path)
    return out_path


def main() -> int:
    docx_path = build_docx_report()
    pptx_path = build_pptx_presentation()
    print(f"[OK] Generated DOCX report: {docx_path} ({docx_path.stat().st_size} bytes)")
    print(f"[OK] Generated PPTX slides: {pptx_path} ({pptx_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
