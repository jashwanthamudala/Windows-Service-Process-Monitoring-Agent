"""Reusable declarative detection rules engine (Module G)."""

from __future__ import annotations

from typing import Iterable

from winmon.analysis.authorization import ProcessAuthAssessment
from winmon.analysis.process_tree import ProcessLineageEvent
from winmon.analysis.service_auditor import ServiceAuditAssessment
from winmon.models import (
    DetectionRule,
    DiffResult,
    Finding,
    ProcessRecord,
    ServiceRecord,
    VerificationStatus,
)
from winmon.utils import utc_now_iso

_DEFAULT_UNSIGNED_STATUSES = {"NotSigned", "HashMismatch", "UnknownError", "NotTrusted"}


def _ver_status(data_source: str, default: VerificationStatus) -> str:
    if data_source == "synthetic":
        return VerificationStatus.SYNTHETIC.value
    return default.value


class DetectionRulesEngine:
    """Evaluates declarative JSON detection rules over analysis and diff outputs."""

    def __init__(self, rules: Iterable[DetectionRule]) -> None:
        self.all_rules: list[DetectionRule] = list(rules)
        self.rules_by_type: dict[str, list[DetectionRule]] = {}
        for rule in self.all_rules:
            if not rule.enabled:
                continue
            ctype = str(rule.conditions.get("type", ""))
            self.rules_by_type.setdefault(ctype, []).append(rule)

    def evaluate(
        self,
        lineage_events: Iterable[ProcessLineageEvent] = (),
        auth_assessments: Iterable[ProcessAuthAssessment] = (),
        service_assessments: Iterable[ServiceAuditAssessment] = (),
        process_diff: DiffResult | None = None,
        service_diff: DiffResult | None = None,
        timestamp: str | None = None,
    ) -> list[Finding]:
        """Run all enabled detection rules and return structured `Finding` objects."""
        ts = timestamp or utc_now_iso()
        findings: list[Finding] = []

        findings.extend(self._eval_lineage(lineage_events, ts))
        findings.extend(self._eval_process_auth(auth_assessments, ts))
        findings.extend(self._eval_process_diff(process_diff, ts))
        findings.extend(self._eval_service_diff(service_diff, ts))
        findings.extend(self._eval_service_audit(service_assessments, ts))

        return findings

    def _eval_lineage(
        self, events: Iterable[ProcessLineageEvent], ts: str
    ) -> list[Finding]:
        findings: list[Finding] = []
        for evt in events:
            for rule in self.rules_by_type.get(evt.event_type, ()):
                proc = evt.process
                sev = evt.severity_override or rule.severity
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=sev,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=evt.description,
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            proc.data_source, VerificationStatus.SUSPICIOUS
                        ),
                        timestamp=ts,
                        process_name=proc.name,
                        pid=proc.pid,
                        ppid=proc.ppid,
                        parent_name=evt.parent_name,
                        executable_path=proc.exe_path,
                        evidence={
                            "execution_chain": " -> ".join(evt.chain) if evt.chain else None,
                            "cmdline": proc.cmdline_str,
                            "username": proc.username,
                            "newly_observed_edge": evt.is_newly_observed_edge,
                            "matched_prefix": evt.matched_prefix,
                            "signature_status": proc.signature_status,
                        },
                        data_source=proc.data_source,
                    )
                )
        return findings

    def _eval_process_auth(
        self, assessments: Iterable[ProcessAuthAssessment], ts: str
    ) -> list[Finding]:
        findings: list[Finding] = []
        for a in assessments:
            proc = a.process

            if a.is_blacklisted:
                for rule in self.rules_by_type.get("process_blacklist", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=f"Blacklisted process '{proc.name}' observed.",
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                proc.data_source, VerificationStatus.CONFIRMED
                            ),
                            timestamp=ts,
                            process_name=proc.name,
                            pid=proc.pid,
                            ppid=proc.ppid,
                            parent_name=proc.parent_name,
                            executable_path=proc.exe_path,
                            evidence={"cmdline": proc.cmdline_str, "username": proc.username},
                            data_source=proc.data_source,
                        )
                    )

            if a.untrusted_path_prefix:
                for rule in self.rules_by_type.get("untrusted_path", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Process '{proc.name}' running from untrusted/temporary location "
                                f"matching '{a.untrusted_path_prefix}'."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                proc.data_source, VerificationStatus.SUSPICIOUS
                            ),
                            timestamp=ts,
                            process_name=proc.name,
                            pid=proc.pid,
                            ppid=proc.ppid,
                            parent_name=proc.parent_name,
                            executable_path=proc.exe_path,
                            evidence={
                                "matched_prefix": a.untrusted_path_prefix,
                                "signature_status": proc.signature_status,
                                "cmdline": proc.cmdline_str,
                            },
                            data_source=proc.data_source,
                        )
                    )

            if a.is_unknown:
                for rule in self.rules_by_type.get("unknown_process", ()):
                    reason = (
                        f"Process '{proc.name}' is not in the configured whitelist or baseline."
                        if a.in_baseline is False
                        else f"Process '{proc.name}' is not in the configured whitelist (no baseline loaded)."
                    )
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=reason,
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                proc.data_source, VerificationStatus.HEURISTIC
                            ),
                            timestamp=ts,
                            process_name=proc.name,
                            pid=proc.pid,
                            ppid=proc.ppid,
                            parent_name=proc.parent_name,
                            executable_path=proc.exe_path,
                            evidence={
                                "in_whitelist": a.is_whitelisted,
                                "whitelist_path_mismatch": a.whitelist_path_mismatch,
                                "in_baseline": a.in_baseline,
                                "signature_status": proc.signature_status,
                            },
                            data_source=proc.data_source,
                        )
                    )

            if not a.is_excluded:
                for rule in self.rules_by_type.get("unsigned_binary", ()):
                    statuses = set(rule.conditions.get("statuses", _DEFAULT_UNSIGNED_STATUSES))
                    if proc.signature_status in statuses:
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                rule_name=rule.name,
                                severity=rule.severity,
                                category=rule.category,
                                event_classification=rule.event_classification,
                                reason=(
                                    f"Executable '{proc.name}' reports Authenticode status "
                                    f"'{proc.signature_status}'."
                                ),
                                recommended_action=rule.recommended_action,
                                verification_status=_ver_status(
                                    proc.data_source, VerificationStatus.SUSPICIOUS
                                ),
                                timestamp=ts,
                                process_name=proc.name,
                                pid=proc.pid,
                                ppid=proc.ppid,
                                parent_name=proc.parent_name,
                                executable_path=proc.exe_path,
                                evidence={
                                    "signature_status": proc.signature_status,
                                    "signature_signer": proc.signature_signer,
                                },
                                data_source=proc.data_source,
                            )
                        )

            for match in a.matched_name_patterns:
                for rule in self.rules_by_type.get("name_pattern", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=match.get("severity") or rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Executable name '{proc.name}' matched suspicious pattern: "
                                f"{match['description']}."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                proc.data_source, VerificationStatus.HEURISTIC
                            ),
                            timestamp=ts,
                            process_name=proc.name,
                            pid=proc.pid,
                            ppid=proc.ppid,
                            parent_name=proc.parent_name,
                            executable_path=proc.exe_path,
                            evidence={"pattern": match["pattern"], "description": match["description"]},
                            data_source=proc.data_source,
                        )
                    )
        return findings

    def _eval_process_diff(self, diff: DiffResult | None, ts: str) -> list[Finding]:
        if diff is None or diff.baseline_timestamp is None:
            return []
        findings: list[Finding] = []
        for raw in diff.added:
            proc = ProcessRecord.from_dict(raw)
            for rule in self.rules_by_type.get("baseline_process_added", ()):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=f"Newly observed process relative to baseline: '{proc.name}'.",
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            proc.data_source, VerificationStatus.CONFIRMED
                        ),
                        timestamp=ts,
                        process_name=proc.name,
                        pid=proc.pid,
                        ppid=proc.ppid,
                        parent_name=proc.parent_name,
                        executable_path=proc.exe_path,
                        evidence={
                            "baseline_timestamp": diff.baseline_timestamp,
                            "stable_key": proc.stable_key,
                        },
                        data_source=proc.data_source,
                    )
                )
        for raw in diff.removed:
            proc = ProcessRecord.from_dict(raw)
            for rule in self.rules_by_type.get("baseline_process_removed", ()):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=f"Process from baseline not observed in current snapshot: '{proc.name}'.",
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            proc.data_source, VerificationStatus.CONFIRMED
                        ),
                        timestamp=ts,
                        process_name=proc.name,
                        executable_path=proc.exe_path,
                        evidence={
                            "baseline_timestamp": diff.baseline_timestamp,
                            "stable_key": proc.stable_key,
                        },
                        data_source=proc.data_source,
                    )
                )
        return findings

    def _eval_service_diff(self, diff: DiffResult | None, ts: str) -> list[Finding]:
        if diff is None or diff.baseline_timestamp is None:
            return []
        findings: list[Finding] = []

        for raw in diff.added:
            svc = ServiceRecord.from_dict(raw)
            startup_l = (svc.startup_type or "").strip().lower()
            for rule in self.rules_by_type.get("baseline_service_added", ()):
                include = {s.lower() for s in rule.conditions.get("startup_types", [])}
                exclude = {s.lower() for s in rule.conditions.get("startup_types_exclude", [])}
                if include and startup_l not in include:
                    continue
                if exclude and startup_l in exclude:
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=(
                            f"Newly registered service '{svc.name}' "
                            f"(startup_type='{svc.startup_type or 'unknown'}')."
                        ),
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            svc.data_source, VerificationStatus.CONFIRMED
                        ),
                        timestamp=ts,
                        service_name=svc.name,
                        executable_path=svc.executable_path or svc.binary_path,
                        evidence={
                            "display_name": svc.display_name,
                            "startup_type": svc.startup_type,
                            "binary_path": svc.binary_path,
                            "account": svc.account,
                            "signature_status": svc.signature_status,
                        },
                        data_source=svc.data_source,
                    )
                )

        for raw in diff.removed:
            svc = ServiceRecord.from_dict(raw)
            for rule in self.rules_by_type.get("baseline_service_removed", ()):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=f"Previously baselined service '{svc.name}' is no longer present.",
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            svc.data_source, VerificationStatus.CONFIRMED
                        ),
                        timestamp=ts,
                        service_name=svc.name,
                        executable_path=svc.executable_path or svc.binary_path,
                        evidence={
                            "baseline_timestamp": diff.baseline_timestamp,
                            "previous_binary_path": svc.binary_path,
                            "previous_startup_type": svc.startup_type,
                        },
                        data_source=svc.data_source,
                    )
                )

        for mod in diff.modified:
            curr = ServiceRecord.from_dict(mod.current_record)
            changed_fields = {c.field_name: c for c in mod.changes}
            for rule in self.rules_by_type.get("baseline_service_modified", ()):
                target_fields = rule.conditions.get("fields", [])
                matched_changes = [
                    changed_fields[f].to_dict() for f in target_fields if f in changed_fields
                ]
                if not matched_changes:
                    continue
                detail = "; ".join(
                    f"{c['field_name']}: '{c['old_value']}' -> '{c['new_value']}'"
                    for c in matched_changes
                )
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        event_classification=rule.event_classification,
                        reason=f"Service '{curr.name}' configuration modified ({detail}).",
                        recommended_action=rule.recommended_action,
                        verification_status=_ver_status(
                            curr.data_source, VerificationStatus.CONFIRMED
                        ),
                        timestamp=ts,
                        service_name=curr.name,
                        executable_path=curr.executable_path or curr.binary_path,
                        evidence={"changes": matched_changes},
                        data_source=curr.data_source,
                    )
                )

        return findings

    def _eval_service_audit(
        self, assessments: Iterable[ServiceAuditAssessment], ts: str
    ) -> list[Finding]:
        findings: list[Finding] = []
        for a in assessments:
            svc = a.service
            if a.untrusted_path_prefix:
                for rule in self.rules_by_type.get("service_untrusted_path", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Service '{svc.name}' binary path resides in untrusted/temporary "
                                f"location '{a.untrusted_path_prefix}'."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                svc.data_source, VerificationStatus.SUSPICIOUS
                            ),
                            timestamp=ts,
                            service_name=svc.name,
                            executable_path=svc.executable_path or svc.binary_path,
                            evidence={
                                "binary_path": svc.binary_path,
                                "matched_prefix": a.untrusted_path_prefix,
                                "startup_type": svc.startup_type,
                            },
                            data_source=svc.data_source,
                        )
                    )

            if a.unusual_account:
                for rule in self.rules_by_type.get("service_unusual_account", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Service '{svc.name}' configured with non-standard account "
                                f"'{svc.account}'."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                svc.data_source, VerificationStatus.SUSPICIOUS
                            ),
                            timestamp=ts,
                            service_name=svc.name,
                            executable_path=svc.executable_path or svc.binary_path,
                            evidence={"account": svc.account, "startup_type": svc.startup_type},
                            data_source=svc.data_source,
                        )
                    )

            if a.unsigned_auto_start:
                for rule in self.rules_by_type.get("service_unsigned_autostart", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Automatic-start service '{svc.name}' binary reports signature "
                                f"status '{svc.signature_status}'."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                svc.data_source, VerificationStatus.SUSPICIOUS
                            ),
                            timestamp=ts,
                            service_name=svc.name,
                            executable_path=svc.executable_path or svc.binary_path,
                            evidence={
                                "signature_status": svc.signature_status,
                                "startup_type": svc.startup_type,
                                "binary_path": svc.binary_path,
                            },
                            data_source=svc.data_source,
                        )
                    )

            if a.has_broad_acl:
                for rule in self.rules_by_type.get("service_broad_acl", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Service '{svc.name}' readable security descriptor shows "
                                "potentially broad modify permissions (not confirmed privesc)."
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                svc.data_source, VerificationStatus.HEURISTIC
                            ),
                            timestamp=ts,
                            service_name=svc.name,
                            executable_path=svc.executable_path or svc.binary_path,
                            evidence={
                                "security_findings": list(svc.security_findings),
                                "security_descriptor_sddl": svc.security_descriptor_sddl,
                            },
                            data_source=svc.data_source,
                        )
                    )

            if a.has_inaccessible_fields:
                for rule in self.rules_by_type.get("service_inaccessible_fields", ()):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            category=rule.category,
                            event_classification=rule.event_classification,
                            reason=(
                                f"Service '{svc.name}' has inaccessible fields under current privileges: "
                                + ", ".join(svc.access_denied_fields)
                            ),
                            recommended_action=rule.recommended_action,
                            verification_status=_ver_status(
                                svc.data_source, VerificationStatus.INACCESSIBLE
                            ),
                            timestamp=ts,
                            service_name=svc.name,
                            executable_path=svc.executable_path or svc.binary_path,
                            evidence={"access_denied_fields": list(svc.access_denied_fields)},
                            data_source=svc.data_source,
                        )
                    )

        return findings
