# Detection Rules Catalog

Source of truth: [`config/rules.json`](../config/rules.json) (Version `1.0.0`, **21 rules**, **19 enabled** by default, **2 disabled** by default).

Every alert separates **Observed Event**, **Suspicious Behavior**, **Policy Violation**, and **Potential Threat**, and records explicit verification status and limitations.

| Rule ID | Name | Category | Classification | Severity | Default | Condition Type |
|---|---|---|---|---|---|---|
| `PROC-LINEAGE-001` | Suspicious Parent-Child Process Chain | Parent-Child Anomaly | Suspicious Behavior | High | Enabled | `parent_child_pair` |
| `PROC-LINEAGE-002` | Script Interpreter Launched by Watched Parent | Parent-Child Anomaly | Suspicious Behavior | Medium | Enabled | `script_from_watched_parent` |
| `PROC-LINEAGE-003` | Executable Launched from Temporary Directory by Parent | Parent-Child Anomaly | Suspicious Behavior | Medium | Enabled | `child_in_untrusted_dir` |
| `PROC-AUTH-001` | Blacklisted Process Detected | Unauthorized Process | Policy Violation | Critical | Enabled | `process_blacklist` |
| `PROC-PATH-001` | Process Executing from Untrusted / Temporary Path | Unauthorized Process | Suspicious Behavior | Medium | Enabled | `untrusted_path` |
| `PROC-AUTH-002` | Unknown Process (Not in Whitelist or Baseline) | Unauthorized Process | Observed Event | Low | Enabled | `unknown_process` |
| `PROC-AUTH-003` | Unsigned or Unverified Executable | Unauthorized Process | Suspicious Behavior | Medium | Enabled | `unsigned_binary` |
| `PROC-NAME-001` | Suspicious Executable Name Pattern | Unauthorized Process | Suspicious Behavior | High | Enabled | `name_pattern` |
| `PROC-BASE-001` | Newly Observed Process Relative to Baseline | Baseline Change | Observed Event | Informational | Enabled | `baseline_process_added` |
| `PROC-BASE-002` | Process Absent Relative to Baseline | Baseline Change | Observed Event | Informational | Disabled | `baseline_process_removed` |
| `SVC-NEW-001` | Newly Registered Windows Service | Service Change | Suspicious Behavior | Medium | Enabled | `baseline_service_added` (non-auto) |
| `SVC-NEW-002` | Newly Registered Automatic-Start Service | Startup / Persistence | Potential Threat | High | Enabled | `baseline_service_added` (`auto`/`auto_delayed`) |
| `SVC-REM-001` | Windows Service Removed | Service Change | Observed Event | Medium | Enabled | `baseline_service_removed` |
| `SVC-MOD-001` | Service Binary Path Modified | Startup / Persistence | Potential Threat | High | Enabled | `baseline_service_modified` (`binary_path`) |
| `SVC-MOD-002` | Service Startup Type Modified | Startup / Persistence | Policy Violation | Medium | Enabled | `baseline_service_modified` (`startup_type`) |
| `SVC-MOD-003` | Service Account Modified | Service Change | Policy Violation | Medium | Enabled | `baseline_service_modified` (`account`) |
| `SVC-CFG-001` | Service Binary in Temporary or User-Writable Directory | Service Audit | Suspicious Behavior | High | Enabled | `service_untrusted_path` |
| `SVC-CFG-002` | Service Configured with Non-Standard Account | Service Audit | Suspicious Behavior | Medium | Enabled | `service_unusual_account` |
| `SVC-CFG-003` | Automatic-Start Service with Unsigned or Unverified Binary | Startup / Persistence | Suspicious Behavior | Medium | Enabled | `service_unsigned_autostart` |
| `SVC-PERM-001` | Service ACL Indicates Potentially Broad Modify Permission | Service Audit | Policy Violation | High | Enabled | `service_broad_acl` |
| `SVC-UNVER-001` | Service Configuration Partially Inaccessible | Service Audit | Observed Event | Informational | Disabled | `service_inaccessible_fields` |

## Representative Evidence, Recommendations & Limitations

- **`PROC-LINEAGE-001`** (`winword.exe → powershell.exe`, `excel.exe → cmd.exe`):
  - *Expected Alert:* `[HIGH] PROC-LINEAGE-001 | proc=powershell.exe | Microsoft Word spawned PowerShell`
  - *Recommendation:* Inspect the full execution chain, command line, parent document, and corroborate with EDR/Sysmon before taking action.
  - *Limitation:* Metadata alone cannot confirm process injection or malicious intent.
- **`PROC-AUTH-001`** (`demo_blocked.exe` in blacklist):
  - *Expected Alert:* `[CRITICAL] PROC-AUTH-001 | Blacklisted process 'demo_blocked.exe' observed.`
  - *Recommendation:* Escalate per incident response policy and confirm execution source, hash, and parent process.
  - *Limitation:* Name-based blacklists can be bypassed by renaming.
- **`PROC-NAME-001`** (`invoice.pdf.exe` double extension / `svch0st.exe` typo-squat):
  - *Expected Alert:* `[HIGH] PROC-NAME-001 | Double file extension masquerading executable as a document or media file.`
  - *Recommendation:* Verify full path, file properties, digital signature, and parent process.
  - *Limitation:* Regex heuristics may miss novel names.
- **`SVC-NEW-002`** (`UnknownServiceXYZ`, `startup_type="auto"`):
  - *Expected Alert:* `[HIGH] SVC-NEW-002 | Newly registered service 'UnknownServiceXYZ' (startup_type='auto').`
  - *Recommendation:* Verify authorization, binary path, signature, and installation origin before approving in baseline.
  - *Limitation:* Legitimate updates and drivers also register auto-start services.
- **`SVC-MOD-001`** (`SampleAppSvc` `binary_path` changed):
  - *Expected Alert:* `[HIGH] SVC-MOD-001 | Service 'SampleAppSvc' configuration modified (binary_path: ...).`
  - *Recommendation:* Compare old vs. new path, inspect new binary signature/hash, and verify change-control records.
  - *Limitation:* Versioned in-place upgrades may alter folder paths.
- **`SVC-PERM-001`** (Readable SDDL granting `DC`/`WD`/`GA`/`SERVICE_ALL_ACCESS` to `Everyone`/`AU`/`Users`/`Interactive`):
  - *Expected Alert:* `[HIGH] SVC-PERM-001 | Readable security descriptor shows potentially broad modify permissions (not confirmed privesc).`
  - *Recommendation:* Perform an administrative ACL review before changing permissions.
  - *Limitation:* Does not prove exploitability without full effective-token evaluation; protected service SDs may return `AccessDenied`.
