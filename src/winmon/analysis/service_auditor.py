"""Windows service configuration auditing module (Modules C & E)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from winmon.config import PolicyConfig
from winmon.models import ServiceRecord
from winmon.utils import path_matches_any_prefix

_AUTO_START_TYPES = {"auto", "automatic", "auto_delayed"}
_UNSIGNED_STATUSES = {"NotSigned", "HashMismatch", "UnknownError", "NotTrusted"}


@dataclass
class ServiceAuditAssessment:
    """Audit facts for a single Windows service record."""

    service: ServiceRecord
    is_auto_start: bool = False
    untrusted_path_prefix: str | None = None
    unusual_account: bool = False
    unsigned_auto_start: bool = False
    has_broad_acl: bool = False
    has_inaccessible_fields: bool = False
    verification_category: str = "verified"  # "verified", "suspicious", "unverified"
    notes: list[str] = field(default_factory=list)


class ServiceAuditor:
    """Evaluates Windows service records for risky paths, accounts, signatures, and ACLs."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy
        self._expected_exact: set[str] = set()
        self._expected_prefixes: list[str] = []
        for acc in policy.expected_service_accounts:
            acc_l = acc.strip().lower()
            if acc_l.endswith("\\"):
                self._expected_prefixes.append(acc_l)
            else:
                self._expected_exact.add(acc_l)

    def _is_expected_account(self, account: str | None) -> bool:
        if not account:
            return True  # Missing/inaccessible account is handled separately
        acc_l = account.strip().lower()
        if acc_l in self._expected_exact:
            return True
        return any(acc_l.startswith(prefix) for prefix in self._expected_prefixes)

    def audit_service(self, svc: ServiceRecord) -> ServiceAuditAssessment:
        """Audit a single service record without treating denied fields as malicious."""
        assessment = ServiceAuditAssessment(service=svc)
        startup = (svc.startup_type or "").strip().lower()
        assessment.is_auto_start = startup in _AUTO_START_TYPES

        if svc.access_denied_fields:
            assessment.has_inaccessible_fields = True
            assessment.verification_category = "unverified"
            assessment.notes.append(
                "Partially inaccessible fields under current privileges: "
                + ", ".join(svc.access_denied_fields)
            )

        target_path = svc.executable_path or svc.binary_path
        if target_path:
            matched_prefix = path_matches_any_prefix(
                target_path, self.policy.service_untrusted_path_prefixes
            )
            if matched_prefix is not None:
                assessment.untrusted_path_prefix = matched_prefix
                assessment.verification_category = "suspicious"
                assessment.notes.append(
                    f"Service binary '{target_path}' resides in untrusted/temporary location '{matched_prefix}'."
                )

        if svc.account and not self._is_expected_account(svc.account):
            assessment.unusual_account = True
            assessment.verification_category = "suspicious"
            assessment.notes.append(
                f"Service runs under non-standard account '{svc.account}'."
            )

        if assessment.is_auto_start and svc.signature_status in _UNSIGNED_STATUSES:
            assessment.unsigned_auto_start = True
            assessment.verification_category = "suspicious"
            assessment.notes.append(
                f"Automatic-start service binary reports signature status '{svc.signature_status}'."
            )

        if svc.security_findings:
            assessment.has_broad_acl = True
            assessment.verification_category = "suspicious"
            assessment.notes.append(
                "Readable service DACL shows broad modify rights (not confirmed privesc): "
                + "; ".join(svc.security_findings)
            )

        return assessment

    def audit_all(self, services: Iterable[ServiceRecord]) -> list[ServiceAuditAssessment]:
        """Audit every service record in a snapshot."""
        return [self.audit_service(svc) for svc in services]
