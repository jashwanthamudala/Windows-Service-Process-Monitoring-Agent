"""Process authorization and anomaly assessment engine (Module D)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from winmon.config import PolicyConfig
from winmon.models import ProcessRecord
from winmon.utils import normalize_path, path_matches_any_prefix


@dataclass
class ProcessAuthAssessment:
    """Policy evaluation facts for a single process record."""

    process: ProcessRecord
    is_whitelisted: bool = False
    is_blacklisted: bool = False
    is_excluded: bool = False
    exclusion_reason: str | None = None
    in_baseline: bool | None = None
    is_unknown: bool = False
    in_trusted_path: bool = False
    untrusted_path_prefix: str | None = None
    whitelist_path_mismatch: bool = False
    matched_name_patterns: list[dict[str, str]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


class AuthorizationAnalyzer:
    """Evaluates active processes against whitelist, blacklist, paths, and exclusions."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy
        self._whitelist: dict[str, list[str]] = {}
        for entry in policy.process_whitelist:
            if isinstance(entry, str):
                self._whitelist[entry.strip().lower()] = []
            else:
                name = str(entry["name"]).strip().lower()
                expected = [str(p) for p in entry.get("expected_paths", [])]
                self._whitelist[name] = expected

        self._blacklist: set[str] = {n.strip().lower() for n in policy.process_blacklist}
        self._compiled_patterns: list[tuple[re.Pattern[str], str, str]] = []
        for entry in policy.suspicious_name_patterns:
            if not entry.get("enabled", True):
                continue
            regex = re.compile(str(entry["pattern"]), re.IGNORECASE)
            self._compiled_patterns.append(
                (
                    regex,
                    str(entry.get("description", "Suspicious executable name pattern")),
                    str(entry.get("severity", "High")),
                )
            )

    def _check_exclusion(self, proc: ProcessRecord) -> tuple[bool, str | None]:
        proc_l = proc.name.strip().lower()
        for excl in self.policy.exclusions:
            if not isinstance(excl, dict) or not excl.get("enabled", True):
                continue
            excl_name = str(excl.get("process_name", "")).strip().lower()
            if excl_name and excl_name != proc_l:
                continue
            prefix = excl.get("path_prefix")
            if prefix:
                if not proc.exe_path or not path_matches_any_prefix(proc.exe_path, [str(prefix)]):
                    continue
            return True, str(excl.get("reason") or "Configured policy exclusion")
        return False, None

    def assess_process(
        self,
        proc: ProcessRecord,
        baseline_keys: set[str] | None = None,
    ) -> ProcessAuthAssessment:
        """Assess a single process against policy and optional baseline keys."""
        assessment = ProcessAuthAssessment(process=proc)
        name_l = proc.name.strip().lower()

        if name_l in self._blacklist:
            assessment.is_blacklisted = True
            assessment.reasons.append(f"Process '{proc.name}' matches policy blacklist.")

        excluded, excl_reason = self._check_exclusion(proc)
        if excluded:
            assessment.is_excluded = True
            assessment.exclusion_reason = excl_reason

        if proc.exe_path:
            assessment.in_trusted_path = (
                path_matches_any_prefix(proc.exe_path, self.policy.trusted_path_prefixes)
                is not None
            )
            untrusted = path_matches_any_prefix(
                proc.exe_path, self.policy.untrusted_path_prefixes
            )
            if untrusted and not assessment.is_excluded:
                assessment.untrusted_path_prefix = untrusted
                assessment.reasons.append(
                    f"Executable path '{proc.exe_path}' resides in untrusted/temporary location '{untrusted}'."
                )

        if name_l in self._whitelist:
            expected_paths = self._whitelist[name_l]
            if not expected_paths or not proc.exe_path:
                assessment.is_whitelisted = True
            else:
                if path_matches_any_prefix(proc.exe_path, expected_paths) is not None:
                    assessment.is_whitelisted = True
                else:
                    # Do NOT treat a masquerading binary outside its expected path as whitelisted
                    assessment.whitelist_path_mismatch = True
                    assessment.reasons.append(
                        f"Whitelisted name '{proc.name}' is running from unexpected path '{proc.exe_path}'."
                    )

        if baseline_keys is not None:
            assessment.in_baseline = proc.stable_key in baseline_keys
        else:
            assessment.in_baseline = None

        if (
            not assessment.is_excluded
            and not assessment.is_whitelisted
            and name_l != "<access_denied>"
            and (assessment.in_baseline is False or assessment.in_baseline is None)
        ):
            assessment.is_unknown = True
            if assessment.in_baseline is False:
                assessment.reasons.append(
                    f"Process '{proc.name}' is neither whitelisted nor present in the approved baseline."
                )
            else:
                assessment.reasons.append(
                    f"Process '{proc.name}' is not in the configured whitelist (no baseline loaded)."
                )

        # Suspicious name patterns evaluated regardless of whitelist if not explicitly excluded
        if not assessment.is_excluded:
            for regex, desc, sev in self._compiled_patterns:
                if regex.search(proc.name):
                    assessment.matched_name_patterns.append(
                        {"pattern": regex.pattern, "description": desc, "severity": sev}
                    )
                    assessment.reasons.append(
                        f"Process name '{proc.name}' matched pattern '{regex.pattern}' ({desc})."
                    )

        # Double-check normalized path consistency note when whitelisted with denied path
        if assessment.is_whitelisted and not proc.exe_path and "exe_path" in proc.access_denied_fields:
            assessment.reasons.append(
                "Executable path could not be verified due to access denied (not treated as malicious)."
            )
        _ = normalize_path  # keep import intent explicit for clarity
        return assessment

    def assess_all(
        self,
        processes: Iterable[ProcessRecord],
        baseline_keys: set[str] | None = None,
    ) -> list[ProcessAuthAssessment]:
        """Evaluate every process record in a snapshot."""
        return [self.assess_process(proc, baseline_keys=baseline_keys) for proc in processes]
