"""Normalized data models for the Windows Service & Process Monitoring Agent."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Alert and rule severity levels ordered from lowest to highest."""

    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        for member in cls:
            if member.value.lower() == normalized:
                return member
        raise ValueError(
            f"Invalid severity '{value}'. Expected one of: "
            + ", ".join(m.value for m in cls)
        )


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class EventClassification(str, Enum):
    """Distinguishes observed telemetry from policy violations and potential threats."""

    OBSERVED = "Observed Event"
    SUSPICIOUS = "Suspicious Behavior"
    POLICY_VIOLATION = "Policy Violation"
    POTENTIAL_THREAT = "Potential Threat"

    @classmethod
    def from_str(cls, value: str) -> EventClassification:
        normalized = value.strip().lower()
        for member in cls:
            if member.value.lower() == normalized:
                return member
        raise ValueError(
            f"Invalid event classification '{value}'. Expected one of: "
            + ", ".join(m.value for m in cls)
        )


class VerificationStatus(str, Enum):
    """Verification/confidence status for findings and collected fields."""

    CONFIRMED = "Confirmed Change"
    SUSPICIOUS = "Potentially Suspicious"
    INACCESSIBLE = "Inaccessible / Unverified"
    SYNTHETIC = "Synthetic Test Data"
    HEURISTIC = "Heuristic Indicator"


@dataclass
class ProcessRecord:
    """Normalized active process snapshot record (Module A)."""

    pid: int
    name: str
    ppid: int | None = None
    parent_name: str | None = None
    exe_path: str | None = None
    cmdline: list[str] | str | None = None
    create_time: float | None = None
    create_time_iso: str | None = None
    username: str | None = None
    status: str | None = None
    signature_status: str = "NotChecked"
    signature_signer: str | None = None
    collection_timestamp: str = ""
    access_denied_fields: list[str] = field(default_factory=list)
    unavailable_fields: list[str] = field(default_factory=list)
    data_source: str = "live"

    @property
    def stable_key(self) -> str:
        """Stable identifier for baseline comparison independent of transient PIDs."""
        norm_name = (self.name or "").strip().lower()
        norm_path = (self.exe_path or "").strip().lower()
        return f"{norm_name}|{norm_path}"

    @property
    def instance_key(self) -> str:
        """Unique process-instance key mitigating PID reuse via creation time."""
        ct = f"{self.create_time:.3f}" if self.create_time is not None else "unknown"
        return f"{self.pid}|{ct}"

    @property
    def cmdline_str(self) -> str | None:
        if self.cmdline is None:
            return None
        if isinstance(self.cmdline, list):
            return " ".join(str(part) for part in self.cmdline)
        return str(self.cmdline)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProcessRecord:
        if "pid" not in data or "name" not in data:
            raise ValueError("ProcessRecord requires 'pid' and 'name' fields.")
        return cls(
            pid=int(data["pid"]),
            name=str(data["name"]),
            ppid=int(data["ppid"]) if data.get("ppid") is not None else None,
            parent_name=data.get("parent_name"),
            exe_path=data.get("exe_path"),
            cmdline=data.get("cmdline"),
            create_time=float(data["create_time"]) if data.get("create_time") is not None else None,
            create_time_iso=data.get("create_time_iso"),
            username=data.get("username"),
            status=data.get("status"),
            signature_status=str(data.get("signature_status", "NotChecked")),
            signature_signer=data.get("signature_signer"),
            collection_timestamp=str(data.get("collection_timestamp", "")),
            access_denied_fields=list(data.get("access_denied_fields", [])),
            unavailable_fields=list(data.get("unavailable_fields", [])),
            data_source=str(data.get("data_source", "live")),
        )


@dataclass
class ServiceRecord:
    """Normalized Windows service snapshot record (Module C)."""

    name: str
    display_name: str | None = None
    description: str | None = None
    status: str | None = None
    startup_type: str | None = None
    binary_path: str | None = None
    executable_path: str | None = None
    account: str | None = None
    service_type: str | None = None
    pid: int | None = None
    delayed_auto_start: bool | None = None
    signature_status: str = "NotChecked"
    signature_signer: str | None = None
    security_descriptor_sddl: str | None = None
    security_findings: list[str] = field(default_factory=list)
    collection_timestamp: str = ""
    access_denied_fields: list[str] = field(default_factory=list)
    unavailable_fields: list[str] = field(default_factory=list)
    data_source: str = "live"

    @property
    def stable_key(self) -> str:
        return (self.name or "").strip().lower()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceRecord:
        if "name" not in data or not str(data["name"]).strip():
            raise ValueError("ServiceRecord requires a non-empty 'name' field.")
        return cls(
            name=str(data["name"]),
            display_name=data.get("display_name"),
            description=data.get("description"),
            status=data.get("status"),
            startup_type=data.get("startup_type"),
            binary_path=data.get("binary_path"),
            executable_path=data.get("executable_path"),
            account=data.get("account"),
            service_type=data.get("service_type"),
            pid=int(data["pid"]) if data.get("pid") is not None else None,
            delayed_auto_start=data.get("delayed_auto_start"),
            signature_status=str(data.get("signature_status", "NotChecked")),
            signature_signer=data.get("signature_signer"),
            security_descriptor_sddl=data.get("security_descriptor_sddl"),
            security_findings=list(data.get("security_findings", [])),
            collection_timestamp=str(data.get("collection_timestamp", "")),
            access_denied_fields=list(data.get("access_denied_fields", [])),
            unavailable_fields=list(data.get("unavailable_fields", [])),
            data_source=str(data.get("data_source", "live")),
        )


@dataclass
class DetectionRule:
    """Declarative detection rule loaded from JSON configuration (Module G)."""

    rule_id: str
    name: str
    description: str
    category: str
    event_classification: str
    severity: str
    conditions: dict[str, Any]
    recommended_action: str
    enabled: bool = True
    limitations: str = ""

    def severity_enum(self) -> Severity:
        return Severity.from_str(self.severity)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Structured detection finding produced by analysis or rules evaluation."""

    rule_id: str
    rule_name: str
    severity: str
    category: str
    event_classification: str
    reason: str
    recommended_action: str
    verification_status: str
    timestamp: str
    process_name: str | None = None
    pid: int | None = None
    ppid: int | None = None
    parent_name: str | None = None
    service_name: str | None = None
    executable_path: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    data_source: str = "live"

    def dedup_key(self) -> str:
        """Stable key used to suppress duplicate alerts within a configured window."""
        target = (
            self.service_name
            or f"{self.process_name or ''}|{self.executable_path or ''}|{self.parent_name or ''}"
        )
        return f"{self.rule_id}|{target.lower()}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Alert:
    """Alert object persisted to JSONL, text log, console, and reports (Module I)."""

    event_id: str
    timestamp: str
    rule_id: str
    rule_name: str
    severity: str
    category: str
    event_classification: str
    reason: str
    recommended_action: str
    verification_status: str
    process_name: str | None = None
    pid: int | None = None
    ppid: int | None = None
    parent_name: str | None = None
    service_name: str | None = None
    executable_path: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    data_source: str = "live"

    @classmethod
    def from_finding(cls, finding: Finding, event_id: str) -> Alert:
        return cls(
            event_id=event_id,
            timestamp=finding.timestamp,
            rule_id=finding.rule_id,
            rule_name=finding.rule_name,
            severity=finding.severity,
            category=finding.category,
            event_classification=finding.event_classification,
            reason=finding.reason,
            recommended_action=finding.recommended_action,
            verification_status=finding.verification_status,
            process_name=finding.process_name,
            pid=finding.pid,
            ppid=finding.ppid,
            parent_name=finding.parent_name,
            service_name=finding.service_name,
            executable_path=finding.executable_path,
            evidence=dict(finding.evidence),
            data_source=finding.data_source,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FieldChange:
    """Represents a single modified field between baseline and current record."""

    field_name: str
    old_value: Any
    new_value: Any

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ModifiedEntry:
    """Represents a baseline record that changed in one or more tracked fields."""

    key: str
    name: str
    changes: list[FieldChange]
    baseline_record: dict[str, Any]
    current_record: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "changes": [c.to_dict() for c in self.changes],
            "baseline_record": self.baseline_record,
            "current_record": self.current_record,
        }


@dataclass
class DiffResult:
    """Result of comparing a baseline snapshot against a current snapshot (Module F)."""

    kind: str  # "process" or "service"
    baseline_timestamp: str | None
    current_timestamp: str
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)
    modified: list[ModifiedEntry] = field(default_factory=list)
    unchanged_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "baseline_timestamp": self.baseline_timestamp,
            "current_timestamp": self.current_timestamp,
            "added_count": len(self.added),
            "removed_count": len(self.removed),
            "modified_count": len(self.modified),
            "unchanged_count": self.unchanged_count,
            "added": self.added,
            "removed": self.removed,
            "modified": [m.to_dict() for m in self.modified],
        }


@dataclass
class Snapshot:
    """Container for a timestamped process or service snapshot."""

    schema_version: str
    kind: str  # "process" or "service"
    created_at: str
    host_summary: dict[str, Any]
    data_source: str
    records: list[dict[str, Any]]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Baseline:
    """Validated baseline record persisted explicitly by the user (Module F)."""

    schema_version: str
    kind: str  # "process" or "service"
    created_at: str
    updated_at: str
    host_summary: dict[str, Any]
    data_source: str
    records: list[dict[str, Any]]
    record_count: int
    sha256_digest: str
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
