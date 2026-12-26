# Windows Service & Process Monitoring Agent

A **defensive, read-only Blue Team monitoring toolkit** built in Python for Windows 11. It monitors active processes, analyzes parent–child execution chains, audits Windows startup services and readable DACL/SDDL permissions, compares state against SHA-256-verified baselines, evaluates configurable JSON detection rules, suppresses duplicate alerts, and exports structured logs and consolidated JSON/HTML/Markdown reports.

> **Safety Guarantee:** Read-only least-privilege inspection only. This agent **never** terminates, quarantines, deletes, or modifies processes, Windows services, registry keys, firewall rules, antivirus settings, or OS configurations, and sends **zero** telemetry over the network.

---

## Key Features

- **Active Process Enumeration (Module A):** Captures PID, PPID, parent name (creation-time PID-reuse checked), path, command line, creation time, user, status, cached Authenticode signature status, and explicit `access_denied_fields` / `unavailable_fields`.
- **Parent–Child Relationship Monitoring (Module B):** Builds PID/PPID process trees, resolves multi-level chains (e.g., `explorer.exe → winword.exe → powershell.exe`), tracks newly observed parent–child edges, and detects abnormal script/temp-directory launches.
- **Windows Service Enumeration & Auditing (Module C & E):** Inspects Win32 services via read-only `pywin32` SCM APIs, captures startup type (`auto`/`auto_delayed`/`manual`/`disabled`), binary path, account, description, and readable SDDL/DACL permissions with canonical **Deny-before-Allow** precedence.
- **Unauthorized Process Detection (Module D):** Policy-driven whitelist (with expected paths), blacklist, trusted/untrusted path checks, unknown process detection, unsigned/unverified binary detection, masquerading regex patterns, and false-positive exclusions.
- **Baseline Management & Diff (Module F):** Explicit initialization and `--update` workflow (refuses silent overwrites), schema + SHA-256 integrity validation, stable-key comparison (`name|normalized_path` for processes, `name` for services), and graceful missing/corrupted baseline handling.
- **Declarative Detection Rules Engine (Module G):** 21 JSON-configured rules (19 enabled, 2 disabled by default) with severity (`Informational`–`Critical`) and classification (`Observed Event`, `Suspicious Behavior`, `Policy Violation`, `Potential Threat`).
- **Near-Real-Time Monitoring (Module H):** Configurable read-only polling with graceful `Ctrl+C`/stop-event shutdown, bounded duration, cycle limits, per-cycle error resilience, and duplicate alert suppression.
- **Alerting & Structured Logging (Module I):** Highlighted console alerts, JSONL event log (`alerts.jsonl`), persistent readable text log (`agent.log`), and graceful handling of inaccessible log directories.
- **Consolidated Reporting (Module J):** Machine-readable JSON report, self-contained HTML5 report, and Markdown summary clearly labeling `live` vs `synthetic` data sources.
- **CLI & Safe Synthetic Demo (Module K):** Simple `argparse` CLI including a 100% synthetic reproducible demonstration (`winmon demo`).

---

## Requirements & Compatibility

- **OS:** Windows 11 (verified on Windows 11 Home Single Language `10.0.26300`, 64-bit)
- **Python:** `3.11+` (verified on CPython `3.13.14`)
- **Privileges:** Standard non-admin user (no elevation required)
- **Dependencies:**
  - Runtime (`requirements.txt`): `psutil==7.2.2`, `pywin32==312`
  - Dev / Docs (`requirements-dev.txt`): `pytest==9.2.0`, `python-docx==1.2.0`, `python-pptx==1.0.2`

---

## Installation

```powershell
# Using uv (recommended)
uv venv .venv --python 3.13
uv pip install --python .venv\Scripts\python.exe -r requirements-dev.txt

# Or standard venv + pip
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

Set `PYTHONPATH` when running directly from source without editable install:

```powershell
$env:PYTHONPATH = "src"
```

---

## Configuration

All policies, thresholds, and rules are stored outside code under `config/`:

- [`config/agent_config.json`](config/agent_config.json) — Polling interval (`5.0s`), duration, signature-checking toggles, cache size, duplicate suppression window (`300s`), log level, console highlighting, and output paths.
- [`config/policies.json`](config/policies.json) — Process whitelist, blacklist, trusted/untrusted paths (with Windows environment variables expanded at runtime), suspicious name regex patterns, script interpreters, parent–child pairs, exclusions, and expected service accounts.
- [`config/rules.json`](config/rules.json) — 21 declarative detection rules with unique IDs, severity, classification, conditions, recommended actions, `enabled` flags, and documented limitations.

See [`docs/detection_rules.md`](docs/detection_rules.md) for the complete rule catalog.

---

## Safe Usage & CLI Commands

```powershell
$env:PYTHONPATH = "src"

# 1. Run reproducible 100% synthetic safe demo (no live OS access)
.venv\Scripts\python.exe -m winmon demo

# 2. Run automated test suite (23 tests)
.venv\Scripts\python.exe -m winmon test

# 3. Initialize live process & service baselines (read-only)
.venv\Scripts\python.exe -m winmon init-baseline --no-signatures

# 4. Explicitly update an existing baseline after verifying changes
.venv\Scripts\python.exe -m winmon init-baseline --update --no-signatures

# 5. Collect standalone read-only snapshots
.venv\Scripts\python.exe -m winmon snapshot-processes --no-signatures
.venv\Scripts\python.exe -m winmon snapshot-services --no-signatures

# 6. Audit services or detect process anomalies
.venv\Scripts\python.exe -m winmon audit-services --no-signatures
.venv\Scripts\python.exe -m winmon detect-processes --no-signatures

# 7. Start bounded near-real-time monitoring session (Ctrl+C stops cleanly)
.venv\Scripts\python.exe -m winmon monitor --interval 10 --duration 60 --no-signatures

# 8. Generate a single-cycle consolidated report (JSON + HTML + MD)
.venv\Scripts\python.exe -m winmon report --no-signatures

# 9. Benchmark actual CPU, RAM, and cycle overhead
.venv\Scripts\python.exe scripts\measure_performance.py --mode synthetic --cycles 5 --interval 0.2
.venv\Scripts\python.exe scripts\measure_performance.py --mode live --cycles 2 --interval 5 --no-signatures
```

*(Omit `--no-signatures` to enable cached read-only Authenticode verification via `Get-AuthenticodeSignature`.)*

---

## Example Verified Outputs

- **Synthetic Demo (`winmon demo`):** `33` alerts emitted (`1` Critical, `8` High, `12` Medium, `6` Low, `6` Informational), `33` duplicates suppressed across 2 cycles. Outputs saved under `data/demo/`.
- **Live Non-Admin Baseline:** `118` unique process entries, `310` Win32 services (`106` auto/auto-delayed).
- **Live 2-Cycle Monitoring (`MON-20261226T125044Z`):** `284` processes, `310` services, `0` errors. Initial run surfaced `2` broad-ACL alerts on `mc-fw-host` and `mc-wps-update`, which manual SDDL inspection revealed used explicit **Deny-before-Allow** ACEs (`D:(D;OICI;DCSDWDWO;;;BU)(A;OICI;DCSDWDWO;;;BU)...`). After upgrading `analyze_sddl_for_broad_rights()` to honor Deny-before-Allow order, `audit-services` returned **`0` alerts**.
- **Automated Tests:** **`23 passed in 1.58s`**.

Full evidence and benchmark details: [`docs/test_matrix.md`](docs/test_matrix.md).

---

## Architecture & Project Structure

```text
Windows Service & Process Monitoring Agent/
├── config/                    # agent_config.json, policies.json, rules.json
├── src/winmon/                # Core package (models, utils, config, signature,
│   ├── collectors/            #   process_collector.py, service_collector.py
│   ├── analysis/              #   process_tree.py, authorization.py, service_auditor.py
│   └── ...                    #   baseline, change_detector, rules_engine, alerting,
│                              #   monitor, reporting, demo, cli
├── tests/                     # 23 unit, synthetic, integration & error-handling tests
├── scripts/                   # measure_performance.py, build_docs.py
├── docs/                      # architecture.md, detection_rules.md, test_matrix.md
│   ├── diagrams/              # 7 Mermaid (.mmd) diagrams + multi-page .drawio XML
│   ├── evidence/              # Real artifact index & screenshot checklist
│   ├── Windows_Monitoring_Agent_Report.docx
│   └── Windows_Monitoring_Agent_Presentation.pptx
├── data/                      # Runtime outputs (gitignored): baselines/, snapshots/, logs/, reports/, demo/
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

---

## Known Limitations

- **Polling gap:** Processes spawning and exiting between poll intervals may not be observed.
- **No confirmed injection telemetry:** Without ETW/Sysmon/kernel callbacks, metadata monitoring flags indirect indicators only.
- **Least-privilege visibility:** Protected/SYSTEM processes and restricted services return `AccessDenied` for selected fields (marked unverified, never malicious).
- **SDDL heuristic:** Readable DACL inspection tracks canonical Deny-before-Allow ACEs, but is not a full Windows effective-token access evaluation and never confirms privilege escalation.
- **Live cycle cost:** Enumerating ~285 processes + 310 services averages ~9.3s wall / ~6.2s CPU per cycle; `10–15s` polling intervals are recommended for sustained monitoring.
- **Startup scope:** Monitoring is intentionally scoped to automatic-start Windows services; Registry Run keys and Startup folders are excluded unless separately approved.

---

## Security & Privacy Considerations

- No outbound network requests or telemetry upload.
- Collected snapshots, baselines, logs, and reports stay strictly inside `data/` (excluded via `.gitignore`).
- Subprocess signature checks use argument lists with stdin JSON (`shell=False`), preventing command injection.
- HTML reports escape all dynamic fields with `html.escape()` to prevent markup/script injection.

---

## Troubleshooting

- **`ModuleNotFoundError: No module named 'winmon'`:** Set `$env:PYTHONPATH = "src"` before running `python -m winmon`.
- **`[REFUSED] Existing baseline found`:** `init-baseline` never silently overwrites baselines. Verify system state, then pass `--update` explicitly.
- **Slow live cycles:** Pass `--no-signatures` and use `--interval 10` or higher.
- **OneDrive sync notes:** `.venv/` and `data/` are gitignored; consider pausing OneDrive sync on `.venv/` if indexing slows down file creation.
