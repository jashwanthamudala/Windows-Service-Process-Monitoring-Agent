# Windows Service & Process Monitoring Agent

A Python-based defensive cybersecurity project for Windows that observes running processes and Windows services, compares their state, detects potentially suspicious behavior, and generates alerts and reports.

> This is a monitoring and detection project, not an antivirus or automatic malware removal tool.

## Table of Contents

1. [What problem does it solve?](#1-what-problem-does-it-solve)
2. [Concepts you should understand first](#2-concepts-you-should-understand-first)
3. [How it works](#3-how-it-works)
4. [What it does and does not do](#4-what-it-does-and-does-not-do)
5. [Requirements](#5-requirements)
6. [Beginner installation (PowerShell)](#6-beginner-installation-powershell)
7. [Live monitoring (optional, after reviewing the documentation)](#7-live-monitoring-optional-after-reviewing-the-documentation)
8. [Important folders](#8-important-folders)
9. [Reading alerts and reports](#9-reading-alerts-and-reports)
10. [Limitations](#10-limitations)
11. [Privacy and responsible use](#11-privacy-and-responsible-use)
12. [More technical documentation](#12-more-technical-documentation)
13. [Possible future improvements](#13-possible-future-improvements)
14. [Project Screenshots](#14-project-screenshots)
    - [Automated Testing](#i-automated-testing)
    - [Synthetic Detection Demonstration](#ii-synthetic-detection-demonstration)
    - [Live Read-Only Monitoring](#iii-live-read-only-monitoring)
    - [Live HTML Detection Report](#iv-live-html-detection-report)
    - [System Architecture](#v-system-architecture)

---

## 1. What problem does it solve?

Malicious or unauthorized software can appear among normal running processes or services. Manually checking every process and service is difficult. This project helps organize that information and highlights events that deserve investigation. An alert is an indicator, not proof of malware.

## 2. Concepts you should understand first

| Term | Simple explanation |
|---|---|
| Process | A running instance of a program. |
| Service | A program managed by Windows that can run without an open application window. |
| PID | The number identifying a running process. |
| PPID | The process ID of the parent that started a process. |
| Baseline | A saved reference snapshot used for later comparison. |
| Polling | Checking system information repeatedly at intervals. |
| Rule | A condition that determines when an alert should be raised. |
| False positive | A legitimate activity incorrectly flagged as suspicious. |
| Synthetic data | Artificial example data, not collected from your computer. |
| SHA-256 | A hash used here to check saved baseline integrity; it does not prove a baseline is trustworthy. |
| DACL / SDDL | Windows access-permission information and its textual representation. |
| Authenticode | A Windows mechanism for verifying digital signatures on files. |

## 3. How it works

```text
Collect process and service information
                ↓
Compare with baseline and evaluate rules
                ↓
Identify potentially suspicious changes
                ↓
Generate alerts and local reports
```

1. Collect information from supported Windows sources.
2. Load configuration and comparison data.
3. Evaluate changes and suspicious patterns.
4. Suppress repeated alerts where applicable.
5. Save logs and reports for investigation.

## 4. What it does and does not do

| It can | It does not implement |
|---|---|
| Observe running processes | Automatically kill processes |
| Inspect Windows services | Disable or reconfigure services |
| Compare snapshots | Remove applications |
| Flag suspicious patterns | Modify firewall rules |
| Generate local reports | Automatically remediate malware |

Windows system inspection is designed to be read-only. The program still writes its own local baseline, log and report files. No administrator elevation is intended to be required, but restricted fields may be unavailable.

## 5. Requirements

- Windows 11 for live Windows monitoring.
- Python 3.11 or newer; use a compatible Windows Python installation.
- PowerShell for the instructions below.
- Internet access for initial package installation.
- Standard user account for intended operation.

Runtime dependencies: `psutil==7.2.2` and Windows-only `pywin32==312`.

Development dependencies include pytest and document-generation libraries.

## 6. Beginner installation (PowerShell)

Open PowerShell in the extracted project root (the folder containing this README). Do not run PowerShell as administrator.

### Step 1: Check Python

```powershell
py --version
```

Use a compatible Python version. If `py` is unavailable, check `python --version` and substitute `python` in the following commands if appropriate.

### Step 2: Create a virtual environment

```powershell
py -m venv .venv
```

This creates a separate environment for this project's Python packages.

### Step 3: Install dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

This installs runtime and development packages. For runtime packages only, replace `requirements-dev.txt` with `requirements.txt`.

### Step 4: Tell Python where the source code is

```powershell
$env:PYTHONPATH = "src"
```

Run this again when opening a new PowerShell session in the project folder.

### Step 5: Run the synthetic demo first

```powershell
.\.venv\Scripts\python.exe -m winmon demo
```

The demo uses artificial example process and service data. It does not need to inspect your live Windows processes and services, but it does create project-local output files. Inspect the generated reports under `data/demo/`.

### Step 6: Run automated tests

```powershell
.\.venv\Scripts\python.exe -m winmon test
```

Passing tests supports the tested behavior; it does not guarantee complete detection or safety under every condition.

## 7. Live monitoring (optional, after reviewing the documentation)

Live commands read system information and create local output files. Review what they collect before running them. Do not run them on a system you are not authorized to inspect.

```powershell
.\.venv\Scripts\python.exe -m winmon init-baseline --no-signatures
.\.venv\Scripts\python.exe -m winmon monitor --interval 10 --duration 60 --no-signatures
```

The first command saves a reference snapshot. The second runs bounded monitoring. `--no-signatures` disables signature checking for these examples. Baseline creation should only happen when the observed system state is appropriate for use as a reference. Never treat an existing baseline as automatically trusted.

## 8. Important folders

| Folder | Purpose |
|---|---|
| `src/winmon/` | Main Python implementation |
| `src/winmon/collectors/` | Collects process and service information |
| `src/winmon/analysis/` | Analyzes process relationships and service information |
| `config/` | Monitoring configuration, policies and rules |
| `tests/` | Automated tests |
| `data/` | Baselines, logs and reports |
| `docs/` | Architecture, detection documentation and test matrix |
| `scripts/` | Performance and document-related scripts |

## 9. Reading alerts and reports

Alerts are investigation leads. Review the associated process or service, its context, the rule that triggered and any available evidence before drawing a conclusion. Missing permissions or unsigned files alone do not establish malicious activity.

Reports may include JSON for programmatic use, HTML for viewing in a browser and Markdown summaries. Live and synthetic results should not be confused.

## 10. Limitations

- Short-lived processes can be missed between polling cycles.
- Protected system information may be inaccessible.
- The agent does not provide kernel-level monitoring or confirmed injection detection.
- Permission analysis is heuristic rather than complete effective-access evaluation.
- Live monitoring has resource overhead.
- Startup monitoring is scoped to supported Windows services, not all persistence mechanisms.

## 11. Privacy and responsible use

Keep live baselines, process paths, command lines, logs and reports private. Review staged files before publishing to GitHub. The intended agent behavior does not upload telemetry; dependency installation may require internet access. Synthetic example data is preferable for public demonstrations.

## 12. More technical documentation

See [TECHNICAL_DETAILS.md](TECHNICAL_DETAILS.md) for the original detailed feature descriptions, command reference, configuration and recorded results.

See [Architecture](docs/architecture.md), [Detection rules](docs/detection_rules.md) and [Test matrix](docs/test_matrix.md).

## 13. Possible future improvements

- More beginner-friendly alert explanations.
- Additional synthetic test cases.
- Improved performance measurements.
- Expanded documentation and diagrams.

Future ideas are not implemented features.

## 14. Project Screenshots

### i. Automated Testing

All 23 automated tests passed.

![Automated Testing](docs/evidence/01_pytest_pass.png)

### ii. Synthetic Detection Demonstration

Safe simulated process and service records demonstrate severity-based detection, alert generation, and duplicate suppression.

![Synthetic Console Alerts](docs/evidence/02_demo_console_alerts.png)

![Synthetic HTML Report](docs/evidence/03_demo_html_report.png)

### iii. Live Read-Only Monitoring

Actual Windows process and service telemetry collected without modifying system settings.

The generated findings represent rule-based observations and baseline differences, not confirmed malware.

![Live Process Alerts](docs/evidence/04a_live_process_alerts.png)

![Live Service Alerts](docs/evidence/04b_live_service_alerts.png)

![Live Monitoring Summary](docs/evidence/04c_live_monitoring_summary.png)

### iv. Live HTML Detection Report

The live monitoring session observed 282 processes and 310 services, generating 72 alerts and suppressing 97 duplicates across two monitoring cycles.

![Live HTML Report](docs/evidence/05_live_html_report.png)

### v. System Architecture

High-level architecture showing collection, analysis, baseline comparison, detection, alert management, and reporting.

![System Architecture](docs/evidence/06_drawio_architecture.png)