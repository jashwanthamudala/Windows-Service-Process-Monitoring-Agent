# Architecture & Module Map

## Design Principles

- **Least Privilege & Read-Only:** Never modifies services, processes, registry keys, firewall rules, or OS security settings.
- **Separation of Concerns:** Collection, analysis, baseline diffing, rule evaluation, alerting, and reporting are independent modules communicating through typed dataclasses (`src/winmon/models.py`).
- **Configuration Over Hardcoding:** Polling intervals, paths, whitelists, blacklists, exclusions, lineage pairs, and detection rules live under `config/*.json`.
- **Testable Without System Changes:** Collectors implement simple provider protocols (`collect() -> list[Record]`), enabling deterministic synthetic testing via `StaticProcessProvider` and `StaticServiceProvider`.
- **Explicit Verification Status:** Differentiates confirmed baseline changes, suspicious heuristics, inaccessible/unverified fields, and synthetic test data.

## Monitoring Approach Selection

| Option | Safety / Privilege | Short-Lived Process Coverage | Complexity | Decision |
|---|---|---|---|---|
| **Configurable Read-Only Polling (`psutil` + `pywin32` SCM)** | Highest (standard user, no subscriptions/COM state) | Limited (misses sub-interval spawn-and-exit) | Low | **Selected default** |
| Read-Only WMI Event Subscriptions (`__InstanceCreationEvent`) | Medium (COM threading, failed inside sandbox) | Better, but still polls internally via `WITHIN` | Medium–High | Documented as future enhancement |
| ETW / Sysmon Event ID 1 | Requires admin/kernel/separate deployment | Full | High | Out of scope for non-admin personal laptop |

## Module Dependency Map

```text
cli.py / demo.py
   ├── config.py ──────────────► models.py, utils.py
   ├── signature.py ───────────► utils.py
   ├── collectors/
   │     ├── process_collector.py ► models.py, utils.py, signature.py
   │     └── service_collector.py ► models.py, utils.py, signature.py
   └── monitor.py (MonitoringSession)
         ├── baseline.py ──────► models.py, utils.py
         ├── change_detector.py► models.py, utils.py
         ├── analysis/
         │     ├── process_tree.py   ► config.py, models.py, utils.py
         │     ├── authorization.py  ► config.py, models.py, utils.py
         │     └── service_auditor.py► config.py, models.py, utils.py
         ├── rules_engine.py ──► models.py, analysis/*
         ├── alerting.py ──────► models.py, utils.py
         └── reporting.py ─────► models.py, monitor.py, utils.py
```

## Diagrams & Flowchart

All diagrams are provided in both Mermaid (`.mmd`) and Draw.io XML (`.drawio`) formats under [`docs/diagrams/`](diagrams/):

- [`architecture.mmd`](diagrams/architecture.mmd) — High-level system architecture
- [`dfd.mmd`](diagrams/dfd.mmd) — Data flow diagram
- [`module_interactions.mmd`](diagrams/module_interactions.mmd) — Sequence / module interaction diagram
- [`process_workflow.mmd`](diagrams/process_workflow.mmd) — Process monitoring workflow
- [`service_workflow.mmd`](diagrams/service_workflow.mmd) — Service auditing workflow
- [`alert_reporting_workflow.mmd`](diagrams/alert_reporting_workflow.mmd) — Alerting & reporting workflow
- [`flowchart.mmd`](diagrams/flowchart.mmd) — End-to-end operational flowchart with error handling
- [`winmon_diagrams.drawio`](diagrams/winmon_diagrams.drawio) — Editable Draw.io multi-page file (Architecture + Flowchart)

## Startup & Persistence Scope (Module E)

Default approved scope monitors **automatic-start Windows services** (`auto` and `auto_delayed`), newly registered startup services, startup-type modifications, and binary-path modifications. Additional startup locations (such as `HKLM\...\Run`, `HKCU\...\Run`, or Startup folders) are intentionally **not** accessed unless separately justified and explicitly approved.
