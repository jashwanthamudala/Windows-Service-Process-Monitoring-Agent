# Verification & Test Matrix

All results below reflect **actual executed runs** on Windows 11 Home Single Language (`10.0.26300`, 64-bit, Python `3.13.14`, non-admin user). Automated test suite total: **`23 passed in 1.58s`**.

## Automated Unit, Synthetic, Integration & Error-Handling Tests

| Test ID | Requirement | Input / Scenario | Expected Result | Actual Result | Status | Evidence | Notes |
|---|---|---|---|---|---|---|---|
| `T-01` | Config & Models | Default `agent_config.json`, `policies.json`, `rules.json` | Valid load, polling mode, key rules present | Loaded cleanly | **PASS** | `tests/test_models_config.py::test_default_configs_load_cleanly` | — |
| `T-02` | Module A/C Models | Process & Service roundtrip dicts, `stable_key`, `instance_key` | Exact roundtrip & deterministic keys | Matched expected keys | **PASS** | `test_process_record_roundtrip_and_keys`, `test_service_record_roundtrip` | — |
| `T-03` | Module G/I Models | `Alert.from_finding` & severity ordering | `Critical > High > Medium > Low > Info` | Passed | **PASS** | `test_alert_from_finding_and_severity_ranking` | — |
| `T-04` | Path Helpers | Quoted/unquoted ImagePath, `\??\`, `\SystemRoot\`, duplicate slashes | Normalized Windows paths & prefix match | Passed after fixing `re.sub` & slash collapse | **PASS** | `test_path_helpers` | Caught 2 real bugs during Phase 3 |
| `T-05` | Error Handling | Invalid interval, invalid regex, duplicate `rule_id`, missing config | Clear `ValueError` / `FileNotFoundError` | Raised expected errors | **PASS** | `test_invalid_configs_raise_clear_errors`, `test_missing_config_raises_file_not_found` | — |
| `T-06` | Module F Integrity | Deterministic SHA-256 canonical hashing | Order-independent identical digest | Passed | **PASS** | `test_canonical_hash_is_deterministic` | — |
| `T-07` | Module A/B PID Reuse | Parent creation time > child creation time | `parent_name=None`, reuse flag recorded | Passed | **PASS** | `tests/test_collectors.py::test_resolve_parent_names_handles_pid_reuse` | Prevents false lineage |
| `T-08` | Module A Resilience | `NoSuchProcess` + per-field `AccessDenied` | Terminated skipped; denied fields recorded | Passed (`2` records kept, `3` denied fields logged) | **PASS** | `test_process_collector_handles_access_denied_and_gone_process` | No crash, not marked malicious |
| `T-09` | Collector Isolation | `StaticProcessProvider` / `StaticServiceProvider` mutation | Caller mutation does not alter provider | Passed | **PASS** | `test_static_providers_return_isolated_copies` | — |
| `T-10` | Module C SDDL | Safe SDDL, risky Allow SDDL, numeric mask, **Deny-before-Allow SDDL** | Flags only un-denied broad modify rights | Passed (McAfee pattern returns `[]`) | **PASS** | `test_sddl_analysis_flags_broad_modify_rights_only` | Real-world false positive fixed |
| `T-11` | Signature Cache | Repeated check + missing file | 2nd lookup served from cache; missing = `FileNotFound` | `mock_run.call_count == 1` | **PASS** | `test_signature_checker_cache_and_missing_file` | — |
| `T-12` | Module B Synthetic | `explorer → winword → powershell`, `excel → cmd`, `winword → python` in Public | Multi-level chain + `PROC-LINEAGE-001/002/003` | All expected rules triggered | **PASS** | `tests/test_analysis_rules.py::test_synthetic_parent_child_chains_and_multilevel_tree` | Synthetic data |
| `T-13` | Module D Synthetic | Excluded `svchost`, spoofed `svchost` in Public, blacklisted exe, `invoice.pdf.exe`, denied signature | Legit excluded; anomalies flagged; denied != unsigned | All assertions passed | **PASS** | `test_authorization_whitelist_blacklist_exclusions_and_patterns` | False-positive reduction verified |
| `T-14` | Modules C/E/F/G Synthetic | New auto-start svc, manual svc, removed svc, modified binary/startup/account, unusual account, unsigned, broad ACL | All 10 corresponding `SVC-*` rules triggered | All assertions passed | **PASS** | `test_baseline_diff_service_audit_and_all_service_rules` | Synthetic data |
| `T-15` | Module F Errors | Missing baseline, tampered record digest, malformed JSON | Graceful `BaselineError` with clear message | Passed | **PASS** | `test_baseline_missing_corrupted_and_tampered_handling` | Prevents silent corruption |
| `T-16` | Module F/G Control | Added/removed process diff + disabled `PROC-BASE-002` | `PROC-BASE-001` fires; disabled rule skipped | Passed | **PASS** | `test_process_diff_added_and_disabled_rule_ignored` | — |
| `T-17` | Full E2E Demo | `run_safe_demo()` (2 synthetic cycles) | All 7 artifacts, dedup suppression, expected rules | `33` alerts, `33` suppressed, all files verified | **PASS** | `tests/test_integration_end_to_end.py::test_end_to_end_demo_produces_all_artifacts_and_findings` | Synthetic data |
| `T-18` | Module I Errors | Unavailable `logs_dir` (file path) + duplicate alert | Graceful warning, no crash, dedup works | `file_logging_available=False`, `suppressed=1` | **PASS** | `test_duplicate_suppression_and_unavailable_log_dir` | — |
| `T-19` | Module H Resilience | Failing collector + missing baseline + `request_stop()` | Logs errors, shuts down cleanly under `2.0s` | `stopped_reason='stop_requested'`, errors logged | **PASS** | `test_monitoring_graceful_stop_and_exception_resilience` | — |
| `T-20` | Module K CLI Safety | `cli demo` + `init-baseline` overwrite refusal + `--update` | Refuses silent overwrite (exit `2`), allows explicit `--update` (`0`) | Passed | **PASS** | `test_cli_demo_and_init_baseline_refuses_silent_overwrite` | Prevents auto-approval |
| `T-21` | Module K Errors | Malformed `--config` JSON | Non-zero exit (`1`) with error message | Passed | **PASS** | `test_cli_invalid_config_returns_nonzero` | — |

## Live Read-Only & Performance Checks (Windows 11, Non-Admin)

| Test ID | Check | Actual Measured Result | Status | Evidence |
|---|---|---|---|---|
| `L-01` | Initial live baseline (`init-baseline --no-signatures`) | `118` unique process entries, `310` Win32 services saved | **PASS** | `data/baselines/*.json` |
| `L-02` | Live 2-cycle monitoring (`monitor --interval 5 --max-cycles 2 --no-signatures`) | `284` procs, `310` svcs, `7` alerts, `6` suppressed, `0` errors (pre-SDDL-fix run) | **PASS** | `data/reports/monitoring_report_20261226T125102Z.{json,html,md}` |
| `L-03` | Live Authenticode check (`C:\Windows\System32\cmd.exe`) | `Valid`, signer `CN=Microsoft Windows, O=Microsoft Corporation, ...` | **PASS** | Direct `SignatureChecker.check_one()` execution |
| `L-04` | Post-SDDL-fix live service audit (`audit-services --no-signatures`) | `0` alerts, `0` suppressed across `310` services (fixed Deny-before-Allow false positive on `mc-fw-host` & `mc-wps-update`) | **PASS** | `data/reports/service_audit_20261226T125408Z.{json,html,md}` |
| `P-01` | Synthetic benchmark (`5` cycles, `0.2s` interval) | Wall `0.993s`, avg `0.199s`/cycle, CPU `0.125s` (`12.59%`), RSS `35.33 → 36.87 MB` (`+1.54 MB`), `32` alerts, `128` suppressed, `0` errors | **PASS** | `scripts/measure_performance.py --mode synthetic` |
| `P-02` | Live benchmark (`2` cycles, `5.0s` interval, no baseline, no signatures) | Wall `18.598s`, avg `9.299s`/cycle, CPU `12.469s` (`67.04%` of 1 core), RSS `35.32 → 41.11 MB` (`+5.80 MB`), `285` procs, `310` svcs, `111` alerts, `199` suppressed, `0` errors | **PASS** | `scripts/measure_performance.py --mode live` |

> **Performance Takeaway:** Full non-admin enumeration of ~285 processes + 310 services with SDDL reads consumes ~4–5s of CPU work per cycle, so a `10–15s` polling interval is recommended for low-overhead sustained live monitoring (and `--no-signatures` when rapid polling is desired).
