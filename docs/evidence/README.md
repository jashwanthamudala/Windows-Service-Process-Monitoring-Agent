# Evidence Index & Screenshot Capture Checklist

No screenshots are fabricated. This folder tracks **verified real artifacts** generated on disk and optional manual screenshots you can capture directly on Windows 11 for your project submission.

## Real Generated Evidence (Verify Locally)

| Evidence Item | Workspace Path | Source |
|---|---|---|
| Synthetic demo baselines | `data/demo/baselines/process_baseline.json`, `service_baseline.json` | `python -m winmon demo` |
| Synthetic demo JSONL alert log | `data/demo/logs/demo_alerts.jsonl` | `python -m winmon demo` (`33` alerts) |
| Synthetic demo text log | `data/demo/logs/demo_agent.log` | `python -m winmon demo` |
| Synthetic demo JSON report | `data/demo/reports/demo_report.json` | `python -m winmon demo` |
| Synthetic demo HTML report | `data/demo/reports/demo_report.html` | `python -m winmon demo` |
| Synthetic demo Markdown summary | `data/demo/reports/demo_summary.md` | `python -m winmon demo` |
| Live baseline snapshot | `data/baselines/process_baseline.json` (`118`), `service_baseline.json` (`310`) | `python -m winmon init-baseline --no-signatures` |
| Live monitoring reports | `data/reports/monitoring_report_20261226T125102Z.{json,html,md}` | `python -m winmon monitor --interval 5 --max-cycles 2 --no-signatures` |
| Post-fix live service audit | `data/reports/service_audit_20261226T125408Z.{json,html,md}` | `python -m winmon audit-services --no-signatures` (`0` alerts) |
| Live alert logs | `data/logs/alerts.jsonl`, `data/logs/agent.log` | Live monitoring session |

## Optional Screenshots to Capture Manually

1. `01_pytest_pass.png` — Terminal showing `.venv\Scripts\python.exe -m pytest` (`23 passed`).
2. `02_demo_console_alerts.png` — Terminal showing `python -m winmon demo` console alerts (`HIGH` / `CRITICAL` highlighted).
3. `03_demo_html_report.png` — Browser showing `data/demo/reports/demo_report.html` KPI cards and expanded evidence panel.
4. `04_live_baseline_monitor.png` — Terminal showing `init-baseline` and `monitor` read-only live counts.
5. `05_live_html_report.png` — Browser showing `data/reports/monitoring_report_*.html`.
6. `06_drawio_architecture.png` — `docs/diagrams/winmon_diagrams.drawio` opened in diagrams.net / VS Code Draw.io extension.
